export type Json = Record<string, unknown>;

export const isRecord = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export const asRecord = (value: unknown): Json =>
  isRecord(value) ? value : {};

export const asList = (value: unknown): unknown[] =>
  Array.isArray(value) ? value : [];

export const asText = (value: unknown, fallback = ""): string => {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return fallback;
};

export const asNumber = (value: unknown): number | null =>
  typeof value === "number" && Number.isFinite(value) ? value : null;

export const strings = (value: unknown): string[] =>
  asList(value).filter((item): item is string => typeof item === "string");