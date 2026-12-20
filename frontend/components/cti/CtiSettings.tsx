"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { collectCti, getCtiHome, getCtiRuns, getCtiSettings, getCtiSources, reconcileCtiRun, saveCtiSettings, type CtiRun, type CtiSettings as Settings } from "@/lib/api/cti";
import { CATEGORIES, CTI_PATH, ctiTime, usd } from "@/lib/cti";
import { useCtiResource } from "@/hooks/useCtiResource";
import { LoadingRows } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/ToastProvider";
import { ApifyCreditCard } from "./ApifyCreditCard";
import { CtiSourceManager } from "./CtiSourceManager";
import { button, input, panel, CtiError, ctiFailure } from "./shared";

export function CtiSettings() {
  const settings = useCtiResource(getCtiSettings);
  const sources = useCtiResource(getCtiSources);
  const history = useCtiResource(getCtiRuns);
  const home = useCtiResource(getCtiHome);
  const [pilotConfirm, setPilotConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [message, setMessage] = useState("");
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  async function pilot() {
    const controller = new AbortController(); pending.current = controller;
    setBusy(true); setPilotConfirm(false); setError(null); setMessage("");
    try {
      const result = await collectCti(true, controller.signal);
      if (controller.signal.aborted) return;
      const text = result.status === "started" ? "Pilot requested. Check collection history after completion; do not launch another pilot while it is unresolved." : "Pilot did not start. Check cooldown, active runs, sources and credit usage.";
      setMessage(text); notify(text, result.status === "started" ? "success" : "warning"); history.retry(); home.retry();
    } catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const setup = settings.data;
  const pilotReady = setup?.configured && setup.deployment_enabled && sources.data?.some(source => source.enabled);
  return <main className="mx-auto min-h-screen max-w-5xl space-y-5 px-4 py-8 sm:py-10">
    <div className="flex flex-wrap gap-4 text-sm"><Link data-phone-back className="text-sky-300 underline" href="/settings">← Settings</Link><Link className="text-sky-300 underline" href={CTI_PATH}>Open CTI Monitor</Link></div>
    <header className="space-y-2"><h1 className="text-2xl font-semibold text-white">Monitoring settings</h1><p className="text-sm text-zinc-400">Owner-only controls. Viewing settings never starts collection or queries Apify billing.</p></header>
    <CtiError error={settings.error} retained={!!setup} retry={settings.retry} />
    {settings.loading && !setup && <LoadingRows rows={2} label="Loading monitoring settings" />}
    {setup && <><section className={`${panel} space-y-3`}><h2 className="font-medium">Setup status</h2><p className="text-sm text-zinc-300">Apify credential: {setup.configured ? "Configured" : "Not configured"} · Cloud collection: {setup.deployment_enabled ? "Enabled" : "Disabled"}</p>{(!setup.configured || !setup.deployment_enabled) && <p className="text-sm text-amber-200">Production setup is incomplete. Apply the CTI migration and configure the server credential and callback/scheduler secrets before enabling cloud collection. Never enter an API token in this page.</p>}<a className="inline-block text-sm text-sky-300 underline" href="https://github.com/Otomen1/ThreatLens/blob/main/docs/CTI_MONITORING.md" target="_blank" rel="noreferrer">Setup and credit-protection guide ↗</a></section><SettingsForm key={JSON.stringify(setup.settings)} settings={setup.settings} ready={setup.configured && setup.deployment_enabled && !!sources.data?.some(source => source.enabled)} onSave={value => { settings.setData({ ...setup, settings: value }); home.retry(); }} /></>}
    <div className="grid items-start gap-5 md:grid-cols-2">{home.data && <ApifyCreditCard usage={home.data.usage} />}<section className={`${panel} space-y-4`}><h2 className="font-medium">Controlled pilot</h2><p className="text-sm text-zinc-400">After validating a small set of sources, test up to 15 raw posts: five per category, with a total charge reservation below $0.10. The free-plan and safety-reserve checks still apply.</p><button className={button} type="button" disabled={busy || !pilotReady} onClick={() => setPilotConfirm(true)}>Review pilot request</button>{!pilotReady && <p className="text-xs text-zinc-400">Cloud configuration and at least one validated enabled source are required.</p>}{pilotConfirm && <div role="alertdialog" aria-labelledby="pilot-title" className="space-y-3 border-l-2 border-amber-400 pl-3"><h3 id="pilot-title" className="text-sm font-medium">Approve a live Apify pilot?</h3><p className="text-xs text-zinc-400">This spends free credit and contacts the selected public sources. The website does not run the pilot automatically.</p><div className="flex flex-wrap gap-2"><button className={button} type="button" onClick={() => void pilot()}>Approve and start pilot</button><button className={button} type="button" onClick={() => setPilotConfirm(false)}>Cancel pilot</button></div></div>}<CtiError error={error} /><p role="status" className="text-sm text-sky-300">{message}</p></section></div>
    <CtiError error={home.error} retained={!!home.data} retry={home.retry} /><CtiError error={sources.error} retained={!!sources.data} retry={sources.retry} />
    {sources.data ? <CtiSourceManager sources={sources.data} onChange={sources.retry} /> : sources.loading && <LoadingRows rows={2} label="Loading source registry" />}
    <section className={`${panel} space-y-4`}><div className="flex flex-wrap items-center justify-between gap-3"><h2 className="font-medium">Collection history</h2><button className={button} type="button" disabled={history.loading} onClick={history.retry}>Reload history</button></div><p className="text-xs text-zinc-400">Latest 30 runs from the last 30 days. Unresolved accounting remains stored until reconciled. Reloading history does not start a collection.</p><CtiError error={history.error} retained={!!history.data} retry={history.retry} />{history.loading && !history.data ? <LoadingRows rows={2} label="Loading collection history" /> : history.data?.length ? history.data.map(run => <RunRow key={run.id} run={run} onChange={() => { history.retry(); home.retry(); }} />) : <p className="text-sm text-zinc-400">No collection runs recorded.</p>}</section>
    <section className={`${panel} space-y-2 text-sm text-zinc-400`}><h2 className="font-medium text-zinc-200">Storage and privacy</h2><p>Unbookmarked reports expire after 90 days. Up to 500 bookmarks remain until removed or required takedown. CTI reports are separate from investigation/Case backup files.</p><p>Disabling monitoring stops new batches. An already-started run may finish and consume its reserved credit. No Ollama connection is needed.</p></section>
  </main>;
}

function SettingsForm({ settings, ready, onSave }: { settings: Settings; ready: boolean; onSave: (value: Settings) => void }) {
  const [value, setValue] = useState(settings);
  const [keywords, setKeywords] = useState(settings.keywords.join(", "));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  async function submit(event: FormEvent) {
    event.preventDefault(); setError(null);
    const words = keywords.split(",").map(word => word.trim()).filter(Boolean);
    if (words.length > 30 || words.some(word => word.length > 80)) { setError(new Error("Use at most 30 comma-separated keywords of up to 80 characters.")); return; }
    const controller = new AbortController(); pending.current = controller; setBusy(true);
    try { const result = await saveCtiSettings({ ...value, keywords: words }, controller.signal); if (!controller.signal.aborted) { onSave(result); notify("Monitoring settings saved. No collection was started."); } }
    catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  return <form onSubmit={submit} className={`${panel} space-y-4`}><h2 className="font-medium">Collection preferences</h2><p className="text-xs text-zinc-400">Changes apply when you save settings. More frequent collection shares the same daily allowance.</p><div className="flex flex-wrap items-center justify-between gap-3"><span className="text-sm">Automatic monitoring</span><button type="button" role="switch" aria-label="Automatic monitoring" aria-checked={value.enabled} disabled={busy || (!value.enabled && !ready)} className={`${button} ${value.enabled ? "bg-zinc-700" : ""}`} onClick={() => setValue(prior => ({ ...prior, enabled: !prior.enabled }))}>{value.enabled ? "On" : "Off"}</button></div><div className="grid gap-3 sm:grid-cols-2"><label className="space-y-1 text-sm">Collection interval<select className={input} value={value.interval_hours} onChange={event => setValue(prior => ({ ...prior, interval_hours: Number(event.target.value) as Settings["interval_hours"] }))}><option value={24}>Daily · 7 AM MYT</option><option value={12}>Every 12 hours</option><option value={6}>Every 6 hours</option></select></label><label className="space-y-1 text-sm">Daily raw limit<input required type="number" min={3} max={60} step={1} className={input} value={value.daily_limit} onChange={event => setValue(prior => ({ ...prior, daily_limit: Number(event.target.value) }))} /></label><label className="space-y-1 text-sm">Monthly raw limit<input required type="number" min={3} max={1860} step={1} className={input} value={value.monthly_limit} onChange={event => setValue(prior => ({ ...prior, monthly_limit: Number(event.target.value) }))} /></label><label className="space-y-1 text-sm">Daily brief maximum<input required type="number" min={1} max={20} step={1} className={input} value={value.brief_limit} onChange={event => setValue(prior => ({ ...prior, brief_limit: Number(event.target.value) }))} /></label></div><label className="block space-y-1 text-sm">Include only posts containing these keywords<input className={input} maxLength={2430} value={keywords} onChange={event => setKeywords(event.target.value)} placeholder="Optional, comma separated" /></label><label className="flex min-h-10 items-center gap-2 text-sm"><input type="checkbox" checked={value.malaysia_only} onChange={event => setValue(prior => ({ ...prior, malaysia_only: event.target.checked }))} />Only retain posts with explicit Malaysia mentions</label><p className="text-xs text-zinc-400">Local filtering happens after collection and does not reduce already-consumed raw-post credit.</p><CtiError error={error} /><button className={button} type="submit" disabled={busy}>{busy ? "Saving settings…" : "Save monitoring settings"}</button></form>;
}

function RunRow({ run, onChange }: { run: CtiRun; onChange: () => void }) {
  const [providerId, setProviderId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  async function reconcile(event: FormEvent) {
    event.preventDefault(); const controller = new AbortController(); pending.current = controller; setBusy(true); setError(null);
    try { await reconcileCtiRun(run.id, run.provider_run_id ?? providerId, controller.signal); if (!controller.signal.aborted) { onChange(); notify("Saved collection checked against Apify. No new Actor was started."); } }
    catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  return <details className="border-t border-zinc-800 pt-3"><summary className="min-h-10 cursor-pointer break-words py-2 text-sm">{CATEGORIES[run.category]} · {run.status} · {ctiTime(run.started_at)}{run.partial ? " · Partial" : ""}</summary><div className="space-y-3 py-2 text-xs text-zinc-400"><p>{run.collected} collected · {run.inserted} added · {run.filtered} filtered · {run.duplicates} duplicates</p><p>Reported cost: {usd(run.reported_micros === null ? null : run.reported_micros / 1_000_000)} · Reservation: {usd(run.reserved_micros / 1_000_000)}</p><p className="break-words">Requested sources: {run.usernames.map(name => `@${name}`).join(", ")}</p><p className="break-words">Observed sources: {run.observed_usernames?.join(", ") || "Not reported"}</p><p>Source build: {run.provider_build ?? "Not supplied"}</p>{["unknown", "running", "ingesting", "launching"].includes(run.status) && <form onSubmit={reconcile} className="space-y-2"><p>Reconcile the existing run instead of starting another chargeable collection.</p>{!run.provider_run_id && <label className="block space-y-1">Existing Apify run ID<input required pattern="[A-Za-z0-9]{1,80}" maxLength={80} className={input} value={providerId} onChange={event => setProviderId(event.target.value)} /></label>}<button className={button} type="submit" disabled={busy}>{busy ? "Checking run…" : "Reconcile existing run"}</button></form>}<CtiError error={error} /></div></details>;
}
