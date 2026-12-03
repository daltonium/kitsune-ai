import React from "react";
import type { NativeStackScreenProps } from "@react-navigation/native-stack";

import { Card } from "../components/Card";
import { EmailScanForm } from "../components/forms/EmailScanForm";
import { FileScanForm } from "../components/forms/FileScanForm";
import { UrlScanForm } from "../components/forms/UrlScanForm";
import { Screen } from "../components/Screen";
import { Body, Heading, Muted } from "../components/Typography";
import { getModule, type ModuleKey } from "../constants/modules";
import type { RootStackParamList } from "../navigation/types";

type Props = NativeStackScreenProps<RootStackParamList, "Module">;

const MB = 1024 * 1024;

function ModuleForm({ moduleKey }: { moduleKey: ModuleKey }) {
  switch (moduleKey) {
    case "phishing_url":
      return <UrlScanForm />;
    case "phishing_email":
      return <EmailScanForm />;
    case "network_intrusion":
      return (
        <FileScanForm
          module="network_intrusion"
          field="file"
          title="Scan network flows"
          extensions={[".csv"]}
          help="Upload a CSV containing the model's flow-feature columns. The server enforces size and row limits."
          actionLabel="Analyze flows"
        />
      );
    case "malware_risk":
      return (
        <FileScanForm
          module="malware_risk"
          field="file"
          title="Scan a Windows executable"
          extensions={[".exe"]}
          maxBytes={10 * MB}
          help="Only .exe files up to 10 MB. The file is analyzed statically in memory and is never executed."
          actionLabel="Analyze file"
        />
      );
      case "suspicious_login":
        return (
          <FileScanForm
            module="suspicious_login"
            field="file"
            title="Scan login events"
            extensions={[".csv"]}
            maxBytes={10 * MB}
            help="Upload a .csv of up to 10 MB and 20,000 events, with timestamp, user_id and device_id (or pc) columns. Optional columns: activity, success, id. Each user needs enough earlier logins to build a history."
            actionLabel="Analyze logins"
          />
        );
  }
}

export function ModuleScreen({ route }: Props) {
  const module = getModule(route.params.moduleKey);

  if (module === undefined) {
    return (
      <Screen>
        <Card>
          <Heading>Unknown module</Heading>
        </Card>
      </Screen>
    );
  }

  return (
    <Screen>
      <Card>
        <Heading>{module.title}</Heading>
        <Body>{module.summary}</Body>
        <Muted>Results are risk estimates, not proof that something is safe or malicious.</Muted>
      </Card>
      <ModuleForm moduleKey={module.key} />
    </Screen>
  );
}