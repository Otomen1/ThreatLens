"use client";

import { useEffect, useRef, useState } from "react";
import { ApiError } from "@/lib/api/client";

/** Private saved-data reads only; no persistence, polling or automatic retries. */
export function useCtiResource<T>(load: (signal: AbortSignal) => Promise<T>, enabled = true) {
  const [data, setData] = useState<T>();
  const [loading, setLoading] = useState(enabled);
  const [error, setError] = useState<ApiError | null>(null);
  const [attempt, setAttempt] = useState(0);
  const revision = useRef(0);
  useEffect(() => {
    const current = ++revision.current;
    if (!enabled) { setLoading(false); return; }
    const controller = new AbortController();
    setLoading(true); setError(null);
    void load(controller.signal).then(value => {
      if (!controller.signal.aborted && current === revision.current) setData(value);
    }).catch((cause: unknown) => {
      if (!controller.signal.aborted && current === revision.current) setError(cause instanceof ApiError ? cause : new ApiError("Saved CTI data could not be loaded."));
    }).finally(() => { if (!controller.signal.aborted && current === revision.current) setLoading(false); });
    return () => { controller.abort(); };
  }, [load, enabled, attempt]);
  return { data, setData, loading, error, retry: () => setAttempt(value => value + 1) };
}
