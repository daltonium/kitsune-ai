import { useCallback, useEffect, useRef, useState } from "react";

import { ApiError, type ScanResult } from "../api/client";
import { useAuth } from "../auth/AuthContext";

export function useScan() {
  const { restoreSession } = useAuth();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const running = useRef(false);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const run = useCallback(
    async (action: () => Promise<ScanResult>) => {
      if (running.current) return;
      running.current = true;
      setBusy(true);
      setError("");
      setResult(null);

      try {
        const scan = await action();
        if (mounted.current) setResult(scan);
      } catch (failure) {
        if (!mounted.current) return;
        setError(
          failure instanceof Error ? failure.message : "The scan failed."
        );
        if (
          failure instanceof ApiError &&
          (failure.status === 401 || failure.status === 403)
        ) {
          void restoreSession();
        }
      } finally {
        running.current = false;
        if (mounted.current) setBusy(false);
      }
    },
    [restoreSession]
  );

  const reset = useCallback(() => {
    setResult(null);
    setError("");
  }, []);

  return { busy, result, error, run, reset };
}