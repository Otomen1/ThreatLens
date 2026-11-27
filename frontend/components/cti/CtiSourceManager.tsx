"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { deleteCtiSource, saveCtiSource, type CtiSource } from "@/lib/api/cti";
import { CATEGORIES, ctiTime, safeEvidenceLink } from "@/lib/cti";
import { useToast } from "@/components/ui/ToastProvider";
import { button, input, panel, CtiError, ctiFailure } from "./shared";

const blank: CtiSource = { username: "", category: "vulnerabilities", enabled: false, validated_at: null, removed: false, identity_url: null, activity_url: null, note: "", last_success_at: null, last_outcome: null };
export function CtiSourceManager({ sources, onChange }: { sources: CtiSource[]; onChange: () => void }) {
  const [editing, setEditing] = useState<CtiSource | null>(null);
  const [removing, setRemoving] = useState<CtiSource | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  async function remove() {
    if (!removing) return;
    const controller = new AbortController(); pending.current = controller;
    setBusy(true); setError(null);
    try { await deleteCtiSource(removing.username, controller.signal); if (!controller.signal.aborted) { setRemoving(null); onChange(); notify("Source removed from monitoring."); } }
    catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  return <section id="sources" className={`${panel} scroll-mt-20 space-y-4`}>
    <div className="flex flex-wrap items-center justify-between gap-3"><h2 className="font-medium text-white">Sources</h2><button className={button} type="button" disabled={busy || sources.length >= 50} onClick={() => { setEditing({ ...blank }); setRemoving(null); }}>Add source</button></div>
    <p className="text-sm text-zinc-400">Candidate accounts stay disabled until you verify their identity and recent relevant activity. An enabled account may still be absent from a capped collection.</p>
    {editing && <SourceEditor key={editing.username || "new"} source={editing} existing={sources.some(item => item.username === editing.username)} onCancel={() => setEditing(null)} onSave={() => { setEditing(null); onChange(); }} />}
    {removing && <div className="space-y-3 border-l-2 border-amber-400 pl-3" role="alertdialog" aria-labelledby="cti-remove-source"><p id="cti-remove-source">Remove @{removing.username} from monitoring?</p><p className="text-sm text-zinc-400">Existing reports remain. The source is retained as a disabled record.</p><div className="flex flex-wrap gap-2"><button type="button" className={button} disabled={busy} onClick={() => void remove()}>Confirm source removal</button><button type="button" className={button} disabled={busy} onClick={() => setRemoving(null)}>Cancel removal</button></div></div>}
    <CtiError error={error} />
    {Object.entries(CATEGORIES).map(([category, label]) => <details key={category} className="border-t border-zinc-800 pt-3"><summary className="min-h-10 cursor-pointer py-2 text-sm text-zinc-200">{label} · {sources.filter(source => source.category === category).length} sources</summary><div className="divide-y divide-zinc-800">{sources.filter(source => source.category === category).map(source => <div key={source.username} className="space-y-2 py-3 text-sm"><div className="flex flex-wrap justify-between gap-2"><p className="font-medium">@{source.username}</p><span className={source.enabled ? "text-sky-300" : "text-zinc-400"}>{source.enabled ? "Enabled" : "Disabled"}</span></div><p className="break-words text-xs text-zinc-400">{source.note || "No source review recorded."}</p><p className="text-xs text-zinc-400">Reviewed: {ctiTime(source.validated_at)} · Last observed: {ctiTime(source.last_success_at)}</p><p className="text-xs text-zinc-400">Collection outcome: {source.last_outcome === "posts_observed" ? "Relevant posts observed" : source.last_outcome === "partial" ? "Partial coverage" : source.last_outcome === "not_reported" ? "No per-source coverage reported" : "Not yet checked"}</p><div className="flex flex-wrap gap-2"><button className={button} type="button" disabled={busy} onClick={() => { setEditing(source); setRemoving(null); }}>Edit @{source.username}</button><button className={button} type="button" disabled={busy} onClick={() => { setRemoving(source); setEditing(null); }}>Remove @{source.username}</button></div></div>)}</div></details>)}
  </section>;
}

function SourceEditor({ source, existing, onCancel, onSave }: { source: CtiSource; existing: boolean; onCancel: () => void; onSave: () => void }) {
  const [value, setValue] = useState(source);
  const [reviewed, setReviewed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  async function submit(event: FormEvent) {
    event.preventDefault(); setError(null);
    if (value.enabled) {
      const activity = safeEvidenceLink(value.activity_url ?? "");
      const validActivity = activity && ["x.com", "www.x.com", "twitter.com", "www.twitter.com"].includes(new URL(activity).hostname)
        && new RegExp(`^/${value.username}/status/\\d+/?$`, "i").test(new URL(activity).pathname);
      const recent = value.validated_at && Date.now() - Date.parse(value.validated_at) < 30 * 86400_000;
      if ((!reviewed && !recent) || !safeEvidenceLink(value.identity_url ?? "") || !validActivity) {
        setError(new Error("Enabling requires an identity link, a recent original post from this account, and your review confirmation.")); return;
      }
    }
    const controller = new AbortController(); pending.current = controller; setBusy(true);
    try {
      await saveCtiSource({ ...value, validated_at: reviewed ? new Date().toISOString() : value.validated_at, removed: false }, controller.signal);
      if (!controller.signal.aborted) { notify("Source configuration saved. No collection was started."); onSave(); }
    } catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  return <form onSubmit={submit} className="space-y-3 rounded-lg border border-zinc-700 p-3"><h3 className="text-sm font-medium">{existing ? "Edit source" : "Add a source"}</h3><div className="grid gap-3 sm:grid-cols-2"><label className="space-y-1 text-sm">X username<input required readOnly={existing} pattern="[A-Za-z0-9_]{1,15}" maxLength={15} className={input} value={value.username} onChange={event => setValue(prior => ({ ...prior, username: event.target.value }))} /></label><label className="space-y-1 text-sm">Category<select className={input} value={value.category} onChange={event => setValue(prior => ({ ...prior, category: event.target.value as CtiSource["category"] }))}>{Object.entries(CATEGORIES).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label></div><label className="block space-y-1 text-sm">Authoritative identity URL<input type="url" maxLength={2000} className={input} value={value.identity_url ?? ""} onChange={event => setValue(prior => ({ ...prior, identity_url: event.target.value || null }))} /></label><label className="block space-y-1 text-sm">Recent original X post URL<input type="url" maxLength={2000} className={input} value={value.activity_url ?? ""} onChange={event => setValue(prior => ({ ...prior, activity_url: event.target.value || null }))} /></label><label className="block space-y-1 text-sm">Source review note<textarea maxLength={500} className={input} value={value.note} onChange={event => setValue(prior => ({ ...prior, note: event.target.value }))} /></label><label className="flex min-h-10 items-center gap-2 text-sm"><input type="checkbox" checked={reviewed} onChange={event => setReviewed(event.target.checked)} />I verified this account’s identity and recent relevant activity.</label><label className="flex min-h-10 items-center gap-2 text-sm"><input type="checkbox" checked={value.enabled} onChange={event => setValue(prior => ({ ...prior, enabled: event.target.checked }))} />Enable this source</label><CtiError error={error} /><div className="flex flex-wrap gap-2"><button className={button} type="submit" disabled={busy}>{busy ? "Saving source…" : "Save source"}</button><button className={button} type="button" disabled={busy} onClick={onCancel}>Cancel editing</button></div></form>;
}
