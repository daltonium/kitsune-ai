import React, { useCallback, useEffect, useState } from "react";
import { ActivityIndicator, StyleSheet, View } from "react-native";

import {
  ApiError,
  changeSubscription,
  createKey,
  getCompany,
  getKeys,
  getPlans,
  getUsage,
  registerCompany,
  revokeKey,
  type ApiKey,
  type CompanyResponse,
  type Plan,
  type UsageReport,
} from "../api/client";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorNotice } from "../components/ErrorNotice";
import { Screen } from "../components/Screen";
import { TextField } from "../components/TextField";
import { Body, Heading, Muted } from "../components/Typography";
import { useTheme } from "../theme/ThemeContext";

function describeError(failure: unknown, fallback: string): string {
  if (!(failure instanceof Error)) return fallback;
  if (
    failure instanceof ApiError &&
    failure.fields &&
    typeof failure.fields === "object" &&
    !Array.isArray(failure.fields)
  ) {
    const parts = Object.entries(failure.fields as Record<string, unknown>).map(
      ([field, value]) =>
        `${field}: ${Array.isArray(value) ? value.map(String).join(" ") : String(value)}`
    );
    if (parts.length > 0) return parts.join(" ");
  }
  return failure.message;
}

export function CompanyScreen() {
  const { theme } = useTheme();
  const [company, setCompany] = useState<CompanyResponse | null>(null);
  const [plans, setPlans] = useState<Plan[]>([]);
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [usage, setUsage] = useState<UsageReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [newKeyName, setNewKeyName] = useState("");
  const [rawKey, setRawKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [companyName, setCompanyName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [website, setWebsite] = useState("");
  const [regError, setRegError] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const companyData = await getCompany();
      const [plansData, keysData, usageData] = await Promise.all([
        getPlans(),
        getKeys(),
        getUsage(30),
      ]);
      setCompany(companyData);
      setPlans(plansData);
      setKeys(keysData);
      setUsage(usageData);
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 404) {
        setCompany(null);
      } else {
        setError(describeError(failure, "Could not load company data."));
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function submitRegistration() {
    setRegError("");
    if (!companyName.trim() || !contactEmail.trim()) {
      setRegError("Company name and contact email are required.");
      return;
    }
    const site = website.trim();
    if (site && !/^https?:\/\//i.test(site)) {
      setRegError("Website must start with http:// or https://.");
      return;
    }
    setBusy(true);
    try {
      await registerCompany({
        company_name: companyName.trim(),
        contact_email: contactEmail.trim(),
        website: site || undefined,
      });
      setCompanyName("");
      setContactEmail("");
      setWebsite("");
      await load();
    } catch (failure) {
      setRegError(describeError(failure, "Registration failed."));
    } finally {
      setBusy(false);
    }
  }

  async function submitNewKey() {
    setError("");
    if (!newKeyName.trim()) {
      setError("Enter a key name.");
      return;
    }
    setBusy(true);
    try {
      const result = await createKey(newKeyName.trim());
      setRawKey(result.api_key);
      setNewKeyName("");
      await load();
    } catch (failure) {
      setError(describeError(failure, "Could not create key."));
    } finally {
      setBusy(false);
    }
  }

  async function doRevoke(keyId: number) {
    setError("");
    setBusy(true);
    try {
      await revokeKey(keyId);
      await load();
    } catch (failure) {
      setError(describeError(failure, "Could not revoke key."));
    } finally {
      setBusy(false);
    }
  }

  async function doChangePlan(planSlug: string, billingMode: string) {
    setError("");
    setBusy(true);
    try {
      await changeSubscription(planSlug, billingMode);
      await load();
    } catch (failure) {
      setError(describeError(failure, "Could not change plan."));
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <Screen>
        <ActivityIndicator color={theme.accentPrimary} />
      </Screen>
    );
  }

  if (!company) {
    return (
      <Screen>
        <Card>
          <Heading>Register your company</Heading>
          <Muted>
            Create a company account to access API keys, plans and usage.
          </Muted>
          <ErrorNotice message={error} />
          <TextField
            label="Company name"
            value={companyName}
            onChangeText={setCompanyName}
            editable={!busy}
          />
          <TextField
            label="Contact email"
            value={contactEmail}
            onChangeText={setContactEmail}
            editable={!busy}
          />
          <TextField
            label="Website (optional)"
            value={website}
            onChangeText={setWebsite}
            editable={!busy}
            hint="Include http:// or https://"
          />
          <ErrorNotice message={regError} />
          <Button
            title={busy ? "Registering..." : "Register company"}
            disabled={busy}
            onPress={() => void submitRegistration()}
          />
        </Card>
      </Screen>
    );
  }

  const subscription = company.subscription;

  return (
    <Screen>
      <ErrorNotice message={error} />

      <Card>
        <Heading>{company.company.company_name}</Heading>
        <Muted>{company.company.contact_email}</Muted>
        {company.company.website ? <Muted>{company.company.website}</Muted> : null}
        <Muted>Active keys: {company.active_keys}</Muted>
      </Card>

      <Card>
        <Heading>Subscription</Heading>
        {subscription ? (
          <>
            <Body>Plan: {subscription.plan.name}</Body>
            <Muted>Status: {subscription.status}</Muted>
            <Muted>Billing: {subscription.billing_mode}</Muted>
            <Muted>
              Period: {subscription.current_period_start} to{" "}
              {subscription.current_period_end}
            </Muted>
            <Muted>
              Quota: {subscription.plan.monthly_quota} requests/month
            </Muted>
          </>
        ) : (
          <Muted>No active subscription.</Muted>
        )}
        <View style={styles.plans}>
          {plans.map((plan) => (
            <Button
              key={plan.slug}
              title={`${plan.name} (₹${plan.price_inr})`}
              disabled={busy}
              onPress={() => void doChangePlan(plan.slug, "monthly")}
            />
          ))}
        </View>
      </Card>

      <Card>
        <Heading>API keys</Heading>
        <TextField
          label="New key name"
          value={newKeyName}
          onChangeText={setNewKeyName}
          editable={!busy}
        />
        <Button
          title={busy ? "Working..." : "Create key"}
          disabled={busy}
          onPress={() => void submitNewKey()}
        />
        {rawKey ? (
          <Card>
            <Body>Copy this key now. It will not be shown again.</Body>
            <Muted>{rawKey}</Muted>
            <Button title="I have copied it" onPress={() => setRawKey(null)} />
          </Card>
        ) : null}
        {keys.map((key) => (
          <View key={key.id} style={styles.keyRow}>
            <Body>{key.name}</Body>
            <Muted>{key.prefix}...</Muted>
            <Muted>Status: {key.status}</Muted>
            {key.status === "active" ? (
              <Button
                title="Revoke"
                disabled={busy}
                onPress={() => void doRevoke(key.id)}
              />
            ) : null}
          </View>
        ))}
      </Card>

      <Card>
        <Heading>Usage (last 30 days)</Heading>
        <Muted>{usage?.note}</Muted>
        {usage ? <Muted>{JSON.stringify(usage, null, 2)}</Muted> : null}
      </Card>
    </Screen>
  );
}

const styles = StyleSheet.create({
  plans: { flexDirection: "row", flexWrap: "wrap", gap: 6, marginTop: 8 },
  keyRow: { gap: 4, marginBottom: 10 },
});