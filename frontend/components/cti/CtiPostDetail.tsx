"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { getCtiPost, reviewCtiPost, updateCtiPost, type CtiEvidence, type CtiPost, type CtiReview } from "@/lib/api/cti";
import { CATEGORIES, ctiBack, ctiTime, originalPostUrl, PRIORITIES, safeEvidenceLink, VERIFICATION } from "@/lib/cti";
import { useCtiResource } from "@/hooks/useCtiResource";
import { LoadingRows } from "@/components/ui/Skeleton";
import { DataLocation } from "@/components/ui/DataLocation";
import { useToast } from "@/components/ui/ToastProvider";
import { button, input, panel, CtiBadges, CtiError, ctiFailure } from "./shared";

export function CtiPostDetail({ id }: { id: string }) {
  const params = useSearchParams();
  const load = useCallback((signal: AbortSignal) => getCtiPost(id, signal), [id]);
  const resource = useCtiResource(load);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  const post = resource.data?.post;
  function replace(updated: CtiPost) { resource.setData(prior => prior ? { ...prior, post: updated } : prior); }
  async function update(kind: "is_read" | "is_bookmarked") {
    if (!post) return;
    const controller = new AbortController(); pending.current = controller;
    setBusy(true); setError(null);
    try {
      const updated = await updateCtiPost(post.id, { [kind]: !post[kind] }, controller.signal);
      if (!controller.signal.aborted) { replace(updated); notify("Report state saved."); }
    } catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const original = post ? originalPostUrl(post) : null;
  return <main className="mx-auto min-h-screen max-w-6xl space-y-5 px-4 py-8 sm:py-10">
    <Link data-phone-back href={ctiBack(params.get("back"))} className="inline-block text-sm text-sky-300 underline">← Back to CTI reports</Link>
    <CtiError error={resource.error} retained={!!post} retry={resource.retry} />
    {!post && resource.loading && <LoadingRows rows={4} label="Loading CTI report" />}
    {post && <><header className="space-y-3"><CtiBadges post={post} /><h1 className="break-words text-2xl font-semibold text-white">Report from @{post.username}</h1><p className="text-sm text-zinc-400">Published {ctiTime(post.published_at)} · Collected {ctiTime(post.collected_at)}</p></header>
      <DataLocation kind="Saved to database" detail={post.is_bookmarked ? "Bookmarked · Retained until removed or required takedown" : "Unbookmarked reports expire after 90 days"} />
      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_280px]"><div className="min-w-0 space-y-5">
        <section className={`${panel} space-y-4`}><h2 className="font-medium">Source-reported information</h2><blockquote className="whitespace-pre-wrap break-words border-l-2 border-zinc-600 pl-4 text-sm leading-relaxed text-zinc-200">{post.text}</blockquote><p className="text-xs text-zinc-400">This is source reporting, not an independent incident confirmation.</p><div className="flex flex-wrap gap-2">{original && <a className={button} href={original} target="_blank" rel="noreferrer">Open original X post ↗</a>}<button className={button} type="button" disabled={busy} aria-pressed={post.is_bookmarked} onClick={() => void update("is_bookmarked")}>{post.is_bookmarked ? "Remove bookmark" : "Bookmark"}</button><button className={button} type="button" disabled={busy} onClick={() => void update("is_read")}>{post.is_read ? "Mark unread" : "Mark read"}</button></div><CtiError error={error} /></section>
        <section className={`${panel} space-y-3`}><h2 className="font-medium">Priority and verification</h2><p className="text-sm text-zinc-300">{post.priority_reason}</p><p className="text-xs text-zinc-400">Priority, confidence and verification describe different things. Engagement metrics are not proof.</p><details className="text-sm"><summary className="min-h-10 cursor-pointer py-2 text-zinc-200">Supporting evidence ({post.evidence.length})</summary><div className="space-y-3 pt-2">{post.evidence.length ? post.evidence.map((evidence, index) => { const url = safeEvidenceLink(evidence.url); return <div key={index} className="space-y-1 break-words text-sm"><p>{evidence.note}</p>{url ? <a className="text-sky-300 underline" href={url} target="_blank" rel="noreferrer">Open supporting source ↗</a> : <p className="text-zinc-400">Unsupported evidence link</p>}</div>; }) : <p className="text-zinc-400">No independent evidence has been attached.</p>}</div></details>{post.reviewed_at && <p className="text-xs text-zinc-400">Owner review saved {ctiTime(post.reviewed_at)}.</p>}
          <details><summary className="min-h-10 cursor-pointer py-2 text-sm text-sky-300">Review evidence</summary><CtiReviewForm key={`${post.id}:${post.reviewed_at ?? "new"}`} post={post} onSave={replace} /></details>
        </section>
        <section className={`${panel} space-y-3`}>
          <h2 className="font-medium">Related intelligence</h2>
          {post.cves.length ? <ul className="space-y-2 text-sm">
            {post.cves.map(cve => <li key={cve}><Link className="text-sky-300 underline" href={`/threat-feed?tab=vulnerabilities&query=${encodeURIComponent(cve)}`}>{cve}: vulnerability context</Link></li>)}
          </ul> : <p className="text-sm text-zinc-400">No exact CVE references were extracted.</p>}
          <p className="text-xs text-zinc-400">A shared CVE provides context for reviewing the vulnerability.</p>
        </section>
      </div><aside className={`${panel} min-w-0 space-y-4`}><h2 className="font-medium">Report facts</h2><dl className="space-y-3 text-sm"><Fact label="Category" value={CATEGORIES[post.category]} /><Fact label="Priority" value={post.priority} /><Fact label="Confidence" value={post.confidence} /><Fact label="Verification" value={VERIFICATION[post.verification]} /><Fact label="CVSS" value="Not supplied" /><Fact label="Regional evidence" value={post.regional_evidence ?? "Not supplied"} /></dl><p className="text-xs text-zinc-400">A Malaysia mention increases relevance, not severity. Original publication and collection times are separate.</p></aside></div>
    </>}
  </main>;
}
function Fact({ label, value }: { label: string; value: string }) { return <div className="space-y-1"><dt className="text-xs text-zinc-400">{label}</dt><dd className="break-words capitalize text-zinc-200">{value}</dd></div>; }

function CtiReviewForm({ post, onSave }: { post: CtiPost; onSave: (post: CtiPost) => void }) {
  const [value, setValue] = useState<CtiReview>({ verification: post.verification, priority: post.priority, reason: "", evidence: post.evidence });
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  function editEvidence(index: number, key: keyof CtiEvidence, text: string) { setValue(prior => ({ ...prior, evidence: prior.evidence.map((item, i) => i === index ? { ...item, [key]: text } : item) })); }
  async function submit(event: FormEvent) {
    event.preventDefault(); setError(null);
    if ((["corroborated", "officially_confirmed"].includes(value.verification) && !value.evidence.length)
      || (value.priority === "critical" && value.verification !== "officially_confirmed")) {
      setError(new Error("Elevated verification needs evidence. Critical priority requires official confirmation and evidence.")); return;
    }
    if (value.evidence.some(item => !safeEvidenceLink(item.url) || !item.note.trim())) { setError(new Error("Use public HTTPS evidence links with a short explanatory note.")); return; }
    const controller = new AbortController(); pending.current = controller; setBusy(true);
    try { const updated = await reviewCtiPost(post.id, value, controller.signal); if (!controller.signal.aborted) { onSave(updated); notify("Evidence review saved."); } }
    catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  return <form onSubmit={submit} className="mt-3 space-y-4"><p className="text-xs text-zinc-400">Record your review and supporting sources. Choosing a status records your judgment; it does not independently verify the evidence.</p><div className="grid gap-3 sm:grid-cols-2"><label className="space-y-1 text-sm">Verification<select className={input} value={value.verification} onChange={event => setValue(prior => ({ ...prior, verification: event.target.value as CtiReview["verification"] }))}>{Object.entries(VERIFICATION).map(([key, text]) => <option value={key} key={key}>{text}</option>)}</select></label><label className="space-y-1 text-sm">Priority<select className={input} value={value.priority} onChange={event => setValue(prior => ({ ...prior, priority: event.target.value as CtiReview["priority"] }))}>{PRIORITIES.map(priority => <option key={priority}>{priority}</option>)}</select></label></div><label className="block space-y-1 text-sm">Review reason<textarea required maxLength={500} className={input} value={value.reason} onChange={event => setValue(prior => ({ ...prior, reason: event.target.value }))} /></label>
    {value.evidence.map((item, index) => <fieldset key={index} className="space-y-2 border-t border-zinc-700 pt-3"><legend className="text-xs text-zinc-400">Evidence {index + 1}</legend><label className="block text-sm">Source URL<input type="url" required maxLength={2000} className={input} value={item.url} onChange={event => editEvidence(index, "url", event.target.value)} /></label><label className="block text-sm">Evidence note<input required maxLength={500} className={input} value={item.note} onChange={event => editEvidence(index, "note", event.target.value)} /></label><button type="button" className={button} onClick={() => setValue(prior => ({ ...prior, evidence: prior.evidence.filter((_, i) => i !== index) }))}>Remove evidence {index + 1}</button></fieldset>)}
    <CtiError error={error} /><div className="flex flex-wrap gap-2"><button type="button" className={button} disabled={busy || value.evidence.length >= 6} onClick={() => setValue(prior => ({ ...prior, evidence: [...prior.evidence, { url: "", note: "" }] }))}>Add evidence</button><button type="submit" className={button} disabled={busy}>{busy ? "Saving review…" : "Save review"}</button></div>
  </form>;
}
