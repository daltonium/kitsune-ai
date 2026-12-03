import React, { useCallback, useEffect, useState } from "react";
import { ActivityIndicator, FlatList, StyleSheet, View } from "react-native";

import {
  ApiError,
  getAlerts,
  getHistory,
  markAlertRead,
  type AlertSummary,
  type HistoryFilters,
  type Paginated,
  type ScanHistoryItem,
} from "../api/client";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { ErrorNotice } from "../components/ErrorNotice";
import { RiskBadge } from "../components/RiskBadge";
import { Screen } from "../components/Screen";
import { Body, Heading, Muted } from "../components/Typography";
import { useTheme } from "../theme/ThemeContext";

const MODULES = [
  "phishing_url",
  "network_intrusion",
  "phishing_email",
  "malware_risk",
  "suspicious_login",
];
const RISKS = ["low", "medium", "high", "critical"];

export function HistoryScreen() {
  const { theme } = useTheme();
  const [scans, setScans] = useState<ScanHistoryItem[]>([]);
  const [nextPage, setNextPage] = useState<string | null>(null);
  const [count, setCount] = useState(0);
  const [alerts, setAlerts] = useState<AlertSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [moduleFilter, setModuleFilter] = useState("");
  const [riskFilter, setRiskFilter] = useState("");

  const loadScans = useCallback(
    async (page: number, filters: HistoryFilters, append: boolean) => {
      if (append) setLoadingMore(true);
      else setLoading(true);
      setError("");
      try {
        const data: Paginated<ScanHistoryItem> = await getHistory(filters, page);
        setScans((prev) => (append ? [...prev, ...data.results] : data.results));
        setNextPage(data.next);
        setCount(data.count);
      } catch (failure) {
        setError(
          failure instanceof Error ? failure.message : "Could not load history."
        );
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    []
  );

  const loadAlerts = useCallback(async () => {
    try {
      const data = await getAlerts({ is_read: "false" });
      setAlerts(data.results);
    } catch {
      // Alerts are secondary; don't block the history list on failure.
    }
  }, []);

  useEffect(() => {
    void loadScans(1, {}, false);
    void loadAlerts();
  }, [loadScans, loadAlerts]);

  function applyFilters(
    nextModule: string = moduleFilter,
    nextRisk: string = riskFilter
  ) {
    const filters: HistoryFilters = {};
    if (nextModule) filters.module = nextModule;
    if (nextRisk) filters.risk_level = nextRisk;
    void loadScans(1, filters, false);
  } 

  function loadMore() {
    if (!nextPage) return;
    const filters: HistoryFilters = {};
    if (moduleFilter) filters.module = moduleFilter;
    if (riskFilter) filters.risk_level = riskFilter;
    const url = new URL(nextPage);
    const page = url.searchParams.get("page") ?? "1";
    void loadScans(Number(page), filters, true);
  }

  async function toggleRead(alert: AlertSummary) {
    try {
      const updated = await markAlertRead(alert.id, !alert.is_read);
      setAlerts((prev) =>
        prev.map((a) => (a.id === updated.id ? updated : a))
      );
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : "Could not update alert."
      );
    }
  }

  function renderScan({ item }: { item: ScanHistoryItem }) {
    const expanded = expandedId === item.scan_id;
    return (
      <Card>
        <View style={styles.row}>
          <Body>{item.module}</Body>
          <RiskBadge level={item.risk_level} />
        </View>
        <Body>{item.prediction}</Body>
        <Muted>{new Date(item.created_at).toLocaleString()}</Muted>
        <Muted>Score: {item.score === null ? "n/a" : item.score.toFixed(4)}</Muted>
        <Button
          title={expanded ? "Hide details" : "View details"}
          onPress={() => setExpandedId(expanded ? null : item.scan_id)}
        />
        {expanded && (
          <View style={styles.details}>
            <Muted>Input: {item.input_summary}</Muted>
            <Muted>Model: {item.model_version || "unknown"}</Muted>
            <Muted>Source: {item.source}</Muted>
            <Muted>
              Processing time:{" "}
              {item.latency_ms === null ? "n/a" : `${item.latency_ms} ms`}
            </Muted>
            <Muted>{item.disclaimer}</Muted>
          </View>
        )}
      </Card>
    );
  }

  return (
    <Screen>
      <Card>
        <Heading>Scan history</Heading>
        <Muted>{count} scans total</Muted>
        <View style={styles.filters}>
          <Button
            title="All modules"
            onPress={() => {
              setModuleFilter("");
              setRiskFilter("");
              applyFilters("", "");
            }}
          />
          {MODULES.map((m) => (
            <Button
              key={m}
              title={m}
              onPress={() => {
                setModuleFilter(m);
                applyFilters(m, riskFilter);
              }}
            />
          ))}
        </View>
        <View style={styles.filters}>
          {RISKS.map((r) => (
            <Button
              key={r}
              title={r}
              onPress={() => {
                setRiskFilter(r);
                applyFilters(moduleFilter, r);
              }}
            />
          ))}
        </View>
        <ErrorNotice message={error} />
      </Card>

      {alerts.length > 0 && (
        <Card>
          <Heading>Unread alerts ({alerts.length})</Heading>
          {alerts.map((alert) => (
            <View key={alert.id} style={styles.alertRow}>
              <Body>{alert.title}</Body>
              <Muted>{alert.message}</Muted>
              <Button
                title={alert.is_read ? "Read" : "Mark as read"}
                onPress={() => void toggleRead(alert)}
              />
            </View>
          ))}
        </Card>
      )}

      {loading ? (
        <ActivityIndicator color={theme.accentPrimary} />
      ) : (
        <FlatList
          data={scans}
          keyExtractor={(item) => item.scan_id}
          renderItem={renderScan}
          ListEmptyComponent={
            <Card>
              <Muted>No scans match the current filters.</Muted>
            </Card>
          }
          ListFooterComponent={
            nextPage ? (
              <Button
                title={loadingMore ? "Loading..." : "Load more"}
                disabled={loadingMore}
                onPress={loadMore}
              />
            ) : undefined
          }
        />
      )}
    </Screen>
  );
}

const styles = StyleSheet.create({
  row: { flexDirection: "row", justifyContent: "space-between", gap: 8 },
  filters: { flexDirection: "row", flexWrap: "wrap", gap: 6, marginVertical: 6 },
  details: { marginTop: 8, gap: 4 },
  alertRow: { gap: 4, marginBottom: 10 },
});