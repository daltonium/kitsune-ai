import type { ModuleKey } from "../constants/modules";

const DEFAULT_TIMEOUT_MS = 8000;
const SCAN_TIMEOUT_MS = 60000;

export const API_URL = (
  process.env.EXPO_PUBLIC_API_URL || "http://localhost:8000"
).replace(/\/+$/, "");

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number | null,
    public code: string,
    public fields: unknown = null
  ) {
    super(message);
    this.name = "ApiError";
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

type Options = {
  method?: string;
  json?: unknown;
  form?: FormData;
  csrf?: string;
  timeoutMs?: number;
};

async function request<T>(path: string, options: Options = {}): Promise<T> {
  const method = options.method ?? "GET";
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    options.timeoutMs ?? DEFAULT_TIMEOUT_MS
  );

  // Never set Content-Type for FormData: the browser adds the boundary.
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: BodyInit | undefined;
  if (options.form !== undefined) {
    body = options.form;
  } else if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.json);
  }
  if (options.csrf) {
    headers["X-CSRFToken"] = options.csrf;
  }

  try {
    const response = await fetch(`${API_URL}${path}`, {
      method,
      credentials: "include",
      headers,
      signal: controller.signal,
      body,
    });

    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      // Django middleware can return HTML for CSRF failures.
    }

    if (!response.ok) {
      const error =
        isRecord(parsed) && isRecord(parsed.error) ? parsed.error : null;

      let message =
        typeof error?.message === "string"
          ? error.message
          : `Request failed (${response.status}).`;

      if (!error && response.status === 403) {
        message =
          "Access was denied. Your session may have expired; refresh and sign in again.";
      }
      if (response.status === 429) {
        message = "Too many requests. Wait before trying again.";
      }

      throw new ApiError(
        message,
        response.status,
        typeof error?.code === "string" ? error.code : "http_error",
        error?.fields ?? null
      );
    }

    return parsed as T;
  } catch (error) {
    if (error instanceof ApiError) {
      throw error;
    }
    if (error instanceof Error && error.name === "AbortError") {
      throw new ApiError(
        method === "GET"
          ? "The server did not respond in time."
          : "The server did not respond in time. The request may still have completed, so check your history before trying again.",
        null,
        "timeout"
      );
    }
    throw new ApiError(
      "Could not reach the server. Check that Django is running.",
      null,
      "network_error"
    );
  } finally {
    clearTimeout(timer);
  }
}

type CSRFResponse = { csrf_token: string };

async function csrfToken(): Promise<string> {
  const result = await request<CSRFResponse>("/api/auth/csrf/");
  return result.csrf_token;
}

async function csrfPost<T>(path: string, payload: unknown): Promise<T> {
  return request<T>(path, {
    method: "POST",
    json: payload,
    csrf: await csrfToken(),
  });
}

export type User = {
  id: number;
  username: string;
  email: string;
  role: "user" | "company";
};

type AuthResponse = { user: User; csrf_token: string };

export type Registration = {
  username: string;
  email: string;
  password: string;
  password_confirm: string;
};

export const getMe = () => request<{ user: User }>("/api/auth/me/");

export const loginUser = (username: string, password: string) =>
  csrfPost<AuthResponse>("/api/auth/login/", { username, password });

export const registerUser = (data: Registration) =>
  csrfPost<AuthResponse>("/api/auth/register/", data);

export const logoutUser = () =>
  csrfPost<{ message: string; csrf_token: string }>("/api/auth/logout/", {});

export type AlertSummary = {
  id: number;
  scan_id: string;
  severity: string;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
};

export type DashboardResponse = {
  period: {
    days: number;
    date_from: string;
    date_to: string;
    timezone: string;
  };
  total_scans: number;
  period_scans: number;
  period_high_risk_scans: number;
  unread_alerts: number;
  by_module: Record<string, number>;
  by_risk: Record<string, number>;
  daily_scans: { date: string; scans: number }[];
  recent_alerts: AlertSummary[];
  note: string;
};

export const getDashboard = () =>
  request<DashboardResponse>("/api/web/dashboard/?days=7");

export const getHealth = () =>
  request<{ status: string; service: string }>("/api/health/");

export type ScanResult = {
  scan_id: string;
  module: string;
  prediction: string;
  risk_level: string;
  score: number | null;
  explanation: Record<string, unknown>;
  model_version: string;
  latency_ms: number | null;
  input_summary: string;
  source: string;
  created_at: string;
  disclaimer: string;
};

export async function scanJson(
  module: ModuleKey,
  payload: Record<string, string>
): Promise<ScanResult> {
  return request<ScanResult>(`/api/web/scan/${module}/`, {
    method: "POST",
    json: payload,
    csrf: await csrfToken(),
    timeoutMs: SCAN_TIMEOUT_MS,
  });
}

type FormWithFilename = {
  append(name: string, value: Blob, filename?: string): void;
};

export async function scanFile(
  module: ModuleKey,
  field: string,
  file: Blob,
  filename: string
): Promise<ScanResult> {
  const form = new FormData();
  (form as unknown as FormWithFilename).append(field, file, filename);
  return request<ScanResult>(`/api/web/scan/${module}/`, {
    method: "POST",
    form,
    csrf: await csrfToken(),
    timeoutMs: SCAN_TIMEOUT_MS,
  });
}


// ---- History & Alerts ----

export type Paginated<T> = {
  count: number;
  next: string | null;
  previous: string | null;
  results: T[];
};

export type ScanHistoryItem = ScanResult;

export type HistoryFilters = {
  module?: string;
  risk_level?: string;
  source?: string;
  date_from?: string;
  date_to?: string;
};

function buildQuery(params: Record<string, string | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value) search.set(key, value);
  }
  const query = search.toString();
  return query ? `?${query}` : "";
}

export const getHistory = (filters: HistoryFilters = {}, page = 1) =>
  request<Paginated<ScanHistoryItem>>(
    `/api/web/history/${buildQuery({ ...filters, page: String(page) })}`
  );

export const getScanDetail = (scanId: string) =>
  request<ScanHistoryItem>(`/api/web/history/${scanId}/`);

export const getAlerts = (filters: { severity?: string; is_read?: string } = {}, page = 1) =>
  request<Paginated<AlertSummary>>(
    `/api/web/alerts/${buildQuery({ ...filters, page: String(page) })}`
  );

export const markAlertRead = async (alertId: number, isRead: boolean) =>
  request<AlertSummary>(`/api/web/alerts/${alertId}/`, {
    method: "PATCH",
    json: { is_read: isRead },
    csrf: await csrfToken(),
  });

// ---- Company portal ----

export type Plan = {
  slug: string;
  name: string;
  monthly_quota: number;
  rate_limit_per_minute: number;
  price_inr: number;
  allow_pay_as_you_go: boolean;
  overage_price_inr: number;
};

export type Subscription = {
  status: string;
  billing_mode: string;
  payment_provider: string;
  current_period_start: string;
  current_period_end: string;
  plan: Plan;
};

export type Company = {
  company_name: string;
  contact_email: string;
  website: string;
  is_active: boolean;
  created_at: string;
};

export type CompanyResponse = {
  company: Company;
  subscription: Subscription | null;
  active_keys: number;
};

export type ApiKey = {
  id: number;
  name: string;
  prefix: string;
  status: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
};

export type KeyCreateResponse = {
  key: ApiKey;
  api_key: string;
  warning: string;
};

export type UsageReport = {
  subscription: Subscription | null;
  note: string;
  [key: string]: unknown;
};

export const getCompany = () =>
  request<CompanyResponse>("/api/web/company/");

export const getPlans = () =>
  request<Plan[]>("/api/web/company/plans/");

export const registerCompany = (data: {
  company_name: string;
  contact_email: string;
  website?: string;
}) =>
  csrfPost<{ company: Company; subscription: Subscription | null }>(
    "/api/web/company/register/",
    data
  );

export const changeSubscription = (plan: string, billingMode: string) =>
  csrfPost<{ subscription: Subscription; note: string }>(
    "/api/web/company/subscription/",
    { plan, billing_mode: billingMode }
  );

export const getKeys = () =>
  request<ApiKey[]>("/api/web/company/keys/");

export const createKey = (name: string, expiresInDays?: number) =>
  csrfPost<KeyCreateResponse>("/api/web/company/keys/", {
    name,
    ...(expiresInDays ? { expires_in_days: expiresInDays } : {}),
  });

export const revokeKey = (keyId: number) =>
  csrfPost<ApiKey>(`/api/web/company/keys/${keyId}/revoke/`, {});

export const getUsage = (days = 30) =>
  request<UsageReport>(`/api/web/company/usage/?days=${days}`);