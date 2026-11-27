"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { checkApifyCredit, type ApifyUsage } from "@/lib/api/cti";
import { useToast } from "@/components/ui/ToastProvider";
import { ctiTime, usageLabel, usd } from "@/lib/cti";
import { button, panel, CtiError, ctiFailure } from "./shared";

export function ApifyCreditCard({ usage, onChange }: { usage: ApifyUsage; onChange?: (usage: ApifyUsage) => void }) {
  const [updated, setUpdated] = useState<{ base: ApifyUsage; value: ApifyUsage } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [retryAt, setRetryAt] = useState(0);
  const [now, setNow] = useState(() => Date.now());
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  const data = updated?.base === usage ? updated.value : usage;
  useEffect(() => () => pending.current?.abort(), []);
  useEffect(() => {
    if (!retryAt) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [retryAt]);
  async function check() {
    const controller = new AbortController(); pending.current = controller;
    setBusy(true); setError(null);
    try {
      const result = await checkApifyCredit(controller.signal);
      if (controller.signal.aborted) return;
      setUpdated({ base: usage, value: result }); setRetryAt(Date.now() + 300_000); setNow(Date.now());
      onChange?.(result);
      notify("Apify credit usage checked. No collection was started.");
    } catch (cause) {
      if (controller.signal.aborted) return;
      const safe = ctiFailure(cause, "Credit usage could not be checked. Existing values are a previous snapshot.");
      setError(safe); if (safe.retryAt) setRetryAt(safe.retryAt);
    } finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const known = data.allowance_usd !== null && data.account_used_usd !== null;
  const percentage = known && data.used_percent !== null ? Math.max(0, Math.min(100, data.used_percent)) : null;
  return <section className={`${panel} space-y-4`} aria-label="Apify credit usage">
    <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-medium text-white">Apify credit</h2><span className="rounded border border-zinc-700 px-2 py-1 text-xs">{data.plan === "FREE" ? "Free" : "Plan not verified"}</span></div>
    <p className="text-2xl font-semibold tabular-nums text-white">{known ? <>{usd(data.account_used_usd)} <span className="text-sm font-normal text-zinc-400">/ {usd(data.allowance_usd)} used</span></> : "Usage unknown"}</p>
    {percentage !== null && <div role="progressbar" aria-label="Apify free allowance used" aria-valuenow={percentage} aria-valuemin={0} aria-valuemax={100} aria-valuetext={`${percentage.toFixed(1)}% of the verified allowance used`} className="h-2 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full rounded-full ${percentage >= 90 ? "bg-amber-400" : "bg-sky-400"}`} style={{ width: `${percentage}%` }} /></div>}
    <p className="text-sm text-zinc-300" role="status">{usageLabel(data.status)}</p>
    <dl className="space-y-2 text-xs"><Fact label="Available to collect" value={usd(data.available_usd)} /><Fact label="Reserved for runs" value={usd(data.reserved_usd)} /><Fact label="Safety reserve" value={usd(data.safety_reserve_usd)} /><Fact label="ThreatLens-attributed usage" value={usd(data.threatlens_used_usd)} /></dl>
    <div className="space-y-1 text-xs text-zinc-400"><p>Last verified: {ctiTime(data.checked_at)}</p><p>Cycle ends: {ctiTime(data.cycle_end)}</p></div>
    <CtiError error={error} retained={known} />
    <button type="button" className={button} onClick={() => void check()} disabled={busy || !data.configured || retryAt > now}>{busy ? "Checking credit…" : "Check credit usage"}</button>
    {retryAt > now && <p className="text-xs text-zinc-400" role="status">Next credit check in {Math.ceil((retryAt - now) / 1000)}s.</p>}
    <p className="text-xs text-zinc-400">Account-wide usage includes other Actors. Missing usage pauses collection. This button checks account metadata only.</p>
    <Link href="/settings/cti" className="inline-block text-sm text-sky-300 underline">Monitoring settings</Link>
  </section>;
}
function Fact({ label, value }: { label: string; value: string }) { return <div className="flex flex-wrap justify-between gap-2"><dt className="text-zinc-400">{label}</dt><dd className="tabular-nums text-zinc-200">{value}</dd></div>; }
