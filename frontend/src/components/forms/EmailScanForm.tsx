import React, { useState } from "react";

import { scanJson } from "../../api/client";
import { Button } from "../Button";
import { Card } from "../Card";
import { ErrorNotice } from "../ErrorNotice";
import { ResultPanel } from "../ResultPanel";
import { TextField } from "../TextField";
import { Heading } from "../Typography";
import { useScan } from "../../hooks/useScan";

export function EmailScanForm() {
  const { busy, result, error, run, reset } = useScan();
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [localError, setLocalError] = useState("");

  function submit() {
    reset();
    if (body.trim().length < 10) {
      setLocalError("The email body must contain at least 10 characters.");
      return;
    }
    setLocalError("");
    void run(() =>
      scanJson("phishing_email", { subject: subject.trim(), body })
    );
  }

  return (
    <>
      <Card>
        <Heading>Scan an email</Heading>
        <TextField
          label="Subject (optional)"
          value={subject}
          onChangeText={setSubject}
          maxLength={300}
          editable={!busy}
        />
        <TextField
          label="Body"
          value={body}
          onChangeText={setBody}
          multiline
          maxLength={50000}
          editable={!busy}
          hint="Paste the message text. Links are counted but never opened."
        />
        <ErrorNotice message={localError || error} />
        <Button
          title={busy ? "Scanning..." : "Scan email"}
          disabled={busy}
          onPress={submit}
        />
      </Card>
      {result && <ResultPanel result={result} />}
    </>
  );
}