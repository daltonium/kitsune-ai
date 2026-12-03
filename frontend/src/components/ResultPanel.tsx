import React from "react";
import { StyleSheet, View } from "react-native";

import type { ScanResult } from "../api/client";
import {
  asList,
  asNumber,
  asRecord,
  asText,
  isRecord,
  strings,
  type Json,
} from "../utils/explain";
import { Card } from "./Card";
import { RiskBadge } from "./RiskBadge";
import { Body, Heading, Muted } from "./Typography";

function Bullets({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <>
      <Body>{title}</Body>
      {items.map((item, index) => (
        <Muted key={`${index}-${item}`}>• {item}</Muted>
      ))}
    </>
  );
}

function Rows({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <Card>
      <Heading>{title}</Heading>
      {rows.map(([label, value]) => (
        <View key={label} style={styles.row}>
          <Muted>{label}</Muted>
          <Body>{value}</Body>
        </View>
      ))}
    </Card>
  );
}

function termLines(value: unknown): string[] {
  return asList(value).flatMap((item) => {
    if (!isRecord(item)) return [];
    const weight = asNumber(item.weight);
    return [
      `${asText(item.term)}${weight === null ? "" : ` (${weight})`}`,
    ];
  });
}

function Details({ module, ex }: { module: string; ex: Json }) {
  switch (module) {
    case "phishing_url":
      return (
        <Card>
          <Heading>What was found</Heading>
          <Bullets title="Signals" items={strings(ex.signals)} />
          {strings(ex.signals).length === 0 && (
            <Muted>No common suspicious URL patterns were found.</Muted>
          )}
          <Muted>The URL was never visited.</Muted>
        </Card>
      );

    case "phishing_email":
      return (
        <Card>
          <Heading>What was found</Heading>
          <Body>Links in the email: {asText(ex.link_count, "0")}</Body>
          <Bullets
            title="Terms pushing toward phishing"
            items={termLines(ex.top_phishing_terms)}
          />
          <Bullets
            title="Terms pushing toward legitimate"
            items={termLines(ex.top_legitimate_terms)}
          />
          <Muted>{asText(ex.terms_note)}</Muted>
          <Muted>Links were counted, never opened.</Muted>
        </Card>
      );

    case "network_intrusion": {
      const unusual = asList(ex.unusual_features).flatMap((item) => {
        if (!isRecord(item)) return [];
        return [
          `${asText(item.feature)}: value ${asText(item.value)}, typical benign ${asText(item.typical_benign_value)}`,
        ];
      });
      return (
        <>
          <Rows
            title="Flow summary"
            rows={[
              ["Flows analyzed", asText(ex.flows_analyzed, "0")],
              ["Flagged as attacks", asText(ex.attack_count, "0")],
              ["Benign", asText(ex.benign_count, "0")],
              ["Skipped rows", asText(ex.skipped_rows, "0")],
              ["Ignored columns", asText(ex.ignored_columns, "0")],
              ["Highest flow score", asText(ex.max_score, "n/a")],
            ]}
          />
          <Card>
            <Bullets title="Unusual features in the highest-scoring flow" items={unusual} />
            <Muted>{asText(ex.unusual_features_note)}</Muted>
          </Card>
        </>
      );
    }

    case "malware_risk": {
      const facts = Object.entries(asRecord(ex.static_facts)).flatMap(
        ([key, value]): [string, string][] =>
          typeof value === "object" ? [] : [[key, asText(value, "n/a")]]
      );
      const groups = asList(ex.top_feature_groups).flatMap((item) => {
        if (!isRecord(item)) return [];
        return [`${asText(item.group)}: ${asText(item.importance)}`];
      });
      return (
        <>
          <Rows
            title="File"
            rows={[
              ["Name", asText(ex.file_name, "n/a")],
              ["SHA-256", asText(ex.sha256, "n/a")],
              ["Size (bytes)", asText(ex.file_size_bytes, "n/a")],
              ["File was executed", ex.file_was_executed === false ? "No" : "Unknown"],
            ]}
          />
          <Rows title="Static facts" rows={facts} />
          <Card>
            <Bullets title="Observations" items={strings(ex.signals)} />
            <Muted>{asText(ex.signals_note)}</Muted>
            <Bullets title="Global model importance by feature group" items={groups} />
            <Muted>{asText(ex.top_feature_groups_note)}</Muted>
          </Card>
        </>
      );
    }

    case "suspicious_login": {
      const events = asList(ex.top_events).flatMap((item) => {
        if (!isRecord(item)) return [];
        const reasons = strings(item.reasons).join("; ");
        return [
          `Row ${asText(item.row)} · ${asText(item.time)} · ${asText(item.level)} (${asText(item.risk)})${reasons ? ` — ${reasons}` : ""}`,
        ];
      });
      return (
        <>
          <Rows
            title="Login summary"
            rows={[
              ["Events received", asText(ex.events_received, "0")],
              ["Logons scored", asText(ex.logon_events_scored, "0")],
              ["Flagged", asText(ex.flagged_count, "0")],
              ["Invalid rows dropped", asText(ex.invalid_rows_dropped, "0")],
              ["Failed events ignored", asText(ex.failed_events_ignored, "0")],
            ]}
          />
          <Card>
            <Bullets title="Most unusual logins" items={events} />
            <Muted>{asText(ex.refs_note)}</Muted>
            <Muted>{asText(ex.limits_note)}</Muted>
          </Card>
        </>
      );
    }

    default:
      return null;
  }
}

export function ResultPanel({ result }: { result: ScanResult }) {
  const ex = asRecord(result.explanation);
  const score =
    result.score === null ? "not provided" : result.score.toFixed(4);

  return (
    <>
      <Card>
        <Heading>Result: {result.prediction}</Heading>
        <RiskBadge level={result.risk_level} />
        <Body>{asText(ex.summary)}</Body>
        <Muted>Model score: {score}</Muted>
        <Muted>{asText(ex.score_note)}</Muted>
      </Card>

      <Details module={result.module} ex={ex} />

      <Card>
        <Muted>Input: {result.input_summary}</Muted>
        <Muted>Model: {result.model_version || "unknown"}</Muted>
        <Muted>
          Processing time: {result.latency_ms === null ? "n/a" : `${result.latency_ms} ms`}
        </Muted>
        <Muted>Scan ID: {result.scan_id}</Muted>
        <Muted>{result.disclaimer}</Muted>
      </Card>
    </>
  );
}

const styles = StyleSheet.create({
  row: { gap: 2, marginBottom: 6 },
});