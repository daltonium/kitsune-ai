import React, { useState } from "react";
import * as DocumentPicker from "expo-document-picker";

import { scanFile } from "../../api/client";
import type { ModuleKey } from "../../constants/modules";
import { useScan } from "../../hooks/useScan";
import { Button } from "../Button";
import { Card } from "../Card";
import { ErrorNotice } from "../ErrorNotice";
import { ResultPanel } from "../ResultPanel";
import { Body, Heading, Muted } from "../Typography";

type Props = {
  module: ModuleKey;
  field: string;
  title: string;
  extensions: string[];
  help: string;
  maxBytes?: number;
  actionLabel: string;
};

type Picked = { name: string; size: number | null; file: Blob };

export function FileScanForm({
  module,
  field,
  title,
  extensions,
  help,
  maxBytes,
  actionLabel,
}: Props) {
  const { busy, result, error, run, reset } = useScan();
  const [picked, setPicked] = useState<Picked | null>(null);
  const [localError, setLocalError] = useState("");

  async function choose() {
    setLocalError("");
    try {
      const pick = await DocumentPicker.getDocumentAsync({
        type: "*/*",
        multiple: false,
        base64: false,
      });
      if (pick.canceled) return;

      const asset = pick.assets[0];
      const lower = asset.name.toLowerCase();
      if (!extensions.some((ext) => lower.endsWith(ext))) {
        setLocalError(`Only ${extensions.join(", ")} files are accepted.`);
        return;
      }
      if (maxBytes && typeof asset.size === "number" && asset.size > maxBytes) {
        setLocalError(
          `File is too large (maximum ${Math.round(maxBytes / 1024 / 1024)} MB).`
        );
        return;
      }
      const file = asset.file as Blob | undefined;
      if (!file) {
        setLocalError(
          "File uploads are only supported in the web version for now."
        );
        return;
      }
      setPicked({ name: asset.name, size: asset.size ?? null, file });
      reset();
    } catch {
      setLocalError("Could not open the file picker.");
    }
  }
  function submit() {
    reset();
    if (!picked) {
      setLocalError("Choose a file first.");
      return;
    }
    setLocalError("");
    void run(() => scanFile(module, field, picked.file, picked.name));
  }

  return (
    <>
      <Card>
        <Heading>{title}</Heading>
        <Muted>{help}</Muted>
        <Button
          title={picked ? "Choose a different file" : "Choose file"}
          disabled={busy}
          onPress={() => void choose()}
        />
        {picked && (
          <Body>
            Selected: {picked.name}
            {picked.size === null ? "" : ` (${picked.size.toLocaleString()} bytes)`}
          </Body>
        )}
        <ErrorNotice message={localError || error} />
        <Button
          title={busy ? "Scanning..." : actionLabel}
          disabled={busy || !picked}
          onPress={submit}
        />
      </Card>
      {result && <ResultPanel result={result} />}
    </>
  );
}