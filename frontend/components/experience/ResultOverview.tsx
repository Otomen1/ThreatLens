"use client";
import { ProviderCoverage } from "./ProviderCoverage";
import { useAppearance } from "@/components/Appearance";
import type { InvestigationResponse, InvestigationSummary } from "@/lib/api";
import { severityLabel, confidenceBandLabel } from "@/lib/investigation";
import { DataLocation } from "@/components/ui/DataLocation";
export function ResultOverview({ data, summary, saved = false, scope = "result" }: { data?: InvestigationResponse | null; summary: InvestigationSummary; saved?: boolean; scope?: string }) {
  const day = useAppearance() === "daybreak";
  return <section aria-label="Result overview" className="space-y-3 rounded-xl border border-zinc-800 bg-zinc-900 p-5 text-sm">
    <div className="flex flex-wrap justify-between gap-2"><h2 className="font-medium text-white">{!day && "At a glance · "}{summary.entity_value}</h2><DataLocation kind={saved ? "Saved to database" : "Temporary"} /></div>
    {day && <div className="mobile-confidence">
      <span className="confidence-ring" style={{ background: `conic-gradient(var(--purple) ${Math.max(0, Math.min(100, summary.overall_confidence.score))}%, var(--line) 0)` }}>
        <b>{summary.overall_confidence.score}</b>
      </span>
      <div><strong>{severityLabel(summary.posture)} posture</strong><p>{confidenceBandLabel(summary.overall_confidence.band)} confidence</p></div>
    </div>}
    <p className="text-zinc-300">{severityLabel(summary.posture)} posture · {confidenceBandLabel(summary.overall_confidence.band)} confidence ({summary.overall_confidence.score})</p>
    {!data && <p className="text-amber-300">Summary-only record: provider coverage and complete snapshot details are unavailable.</p>}
    {data && <>
      {(data.threat_intelligence.agreement?.conflicted || summary.overall_confidence.contested) &&
        <p className="coverage-warning text-amber-300">Conflicting evidence · Check the supporting and contradicting findings before acting.</p>}
      <p className="text-xs text-zinc-400">
        {saved ? "Saved snapshot" : data.cache?.status === "hit" ? `Cached result, ${data.cache.age_seconds ?? 0}s old` :
          data.cache?.status === "bypassed" ? "Lookup failed · No new result cached" : "Retrieved provider result"}
        {!saved && data.cache?.expires_at && " · Cache expires " + new Date(data.cache.expires_at).toLocaleString()}
      </p>
    </>}
    <div className="grid gap-3 sm:grid-cols-2"><div><h3 className="text-zinc-300">{day ? "What we found" : "Key findings"}</h3><ul className="text-zinc-400">{summary.findings.slice(0, 3).map((f) => <li key={f.id}><a className="underline focus-visible:outline" href={`#${scope}-findings`}>{f.title}</a></li>)}</ul>{!summary.findings.length && <p className="text-zinc-500">No findings in this assessment.</p>}</div><div><h3 className="text-zinc-300">{day ? "What you can do" : "Suggested next steps"}</h3><ul className="text-zinc-400">{summary.recommendations.slice(0, 3).map((r, i) => <li key={i}><a className="underline" href={`#${scope}-recommendations`}>{r.action}</a></li>)}</ul>{!summary.recommendations.length && <p className="text-zinc-500">Review source coverage; no specific recommendations were produced.</p>}</div></div>
    {data && <ProviderCoverage data={data} saved={saved} />}
  </section>;
}
