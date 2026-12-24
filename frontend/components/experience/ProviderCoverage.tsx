"use client";

import { useId, useRef } from "react";
import type { InvestigationResponse } from "@/lib/api";

type Source = {
  provider: string;
  provider_display_name?: string | null;
  status: string;
  reputation?: { level: string } | null;
};

const labels: Record<string, string> = {
  ok: "Responded", not_found: "No records", partial: "Partial response",
  timeout: "Timed out", rate_limited: "Rate limited", unauthorized: "Access denied",
  unsupported: "Unsupported", error: "Unavailable",
};

export function coverageRows(data: InvestigationResponse) {
  const rows = new Map<string, Source & { group: string }>();
  function add(group: string, sources: Source[] = []) {
    for (const source of sources) {
      rows.set(group + "/" + source.provider, { ...source, group });
    }
  }
  add("Threat intelligence", data.threat_intelligence.providers);
  add("Knowledge", data.knowledge?.providers);
  add("Exposure", data.exposure?.findings);
  add("Identity", data.identity?.findings);
  return Array.from(rows.values());
}

export function ProviderCoverage({ data, saved }: { data: InvestigationResponse; saved: boolean }) {
  const id = useId();
  const panel = useRef<HTMLDialogElement>(null);
  const rows = coverageRows(data);
  const checked = rows.filter(row => row.status !== "unsupported");
  const responded = checked.filter(row => ["ok", "not_found", "partial"].includes(row.status));
  const incomplete = checked.filter(row => !["ok", "not_found"].includes(row.status));
  const skipped = data.skipped_unconfigured ?? [];
  const attempts = data.provider_attempts;
  const requests = data.cache?.status === "hit" ? 0 : data.new_requests;
  const count = checked.length ? responded.length + " of " + checked.length + " responded" : "No sources checked";
  return <>
    {incomplete.length > 0 && <p className="coverage-warning text-amber-300">
      Partial coverage · {incomplete.map(row => row.provider + " (" + (labels[row.status] ?? "Unavailable") + ")").join(", ")}. Review available evidence before acting.
    </p>}
    <button className="coverage-open" type="button" aria-haspopup="dialog" aria-controls={id}
      onClick={() => panel.current?.showModal()}>
      <span><strong>Provider coverage</strong><small>{count}</small></span>
      <span>{requests == null ? "Usage not recorded" : requests + (saved ? " requests at lookup" : requests === 1 ? " new request" : " new requests")}</span>
      <span aria-hidden="true">›</span>
    </button>
    <dialog id={id} ref={panel} aria-label="Provider coverage" className="coverage-panel">
      <header><h2>Provider coverage</h2><button type="button" aria-label="Close coverage" onClick={() => panel.current?.close()}>×</button></header>
      <strong>{count}</strong>
      <p>Counts include retries. A request attempt can fail before reaching the provider. Actual credit usage may differ.</p>
      {data.cache?.status === "hit" && <p>Cached lookup · 0 new requests. These figures describe the original scan.</p>}
      <ul>{rows.map(row => {
        const remaining = data.quota_at_scan?.[row.provider];
        return <li key={row.group + "/" + row.provider}>
          <div><strong>{row.provider_display_name || row.provider}</strong><span>{labels[row.status] ?? "Unavailable"}</span></div>
          <p>{row.group}{row.reputation && ["ok", "partial"].includes(row.status) && " · " + row.reputation.level.replaceAll("_", " ")}</p>
          <p>Attempts · {attempts ? attempts[row.provider] ?? 0 : "Not recorded"} &nbsp; Remaining at scan · {remaining ?? "Not reported"}</p>
        </li>;
      })}</ul>
      {skipped.length > 0 && <p>Skipped because setup is incomplete · {skipped.join(", ")}</p>}
      <p>Missing records do not establish safety. Opening this panel uses only the investigation results.</p>
      <button type="button" className="coverage-back" onClick={() => panel.current?.close()}>Back to results</button>
    </dialog>
  </>;
}
