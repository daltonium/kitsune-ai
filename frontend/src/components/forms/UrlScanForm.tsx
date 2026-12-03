import React, { useState } from "react";

import { scanJson } from "../../api/client";
import { Button } from "../Button";
import { Card } from "../Card";
import { ErrorNotice } from "../ErrorNotice";
import { ResultPanel } from "../ResultPanel";
import { TextField } from "../TextField";
import { Heading } from "../Typography";
import { useScan } from "../../hooks/useScan";

export function UrlScanForm() {
  const { busy, result, error, run, reset } = useScan();
  const [url, setUrl] = useState("");
  const [localError, setLocalError] = useState("");

  function submit() {
    reset();
    const value = url.trim();
    if (!value) {
      setLocalError("Enter a URL to scan.");
      return;
    }
    setLocalError("");
    void run(() => scanJson("phishing_url", { url: value }));
  }

  return (
    <>
      <Card>
        <Heading>Scan a URL</Heading>
        <TextField
          label="URL"
          value={url}
          onChangeText={setUrl}
          maxLength={2048}
          editable={!busy}
          hint="Must start with http:// or https://. The address is analyzed as text and is never visited."
        />
        <ErrorNotice message={localError || error} />
        <Button
          title={busy ? "Scanning..." : "Scan URL"}
          disabled={busy}
          onPress={submit}
        />
      </Card>
      {result && <ResultPanel result={result} />}
    </>
  );
}