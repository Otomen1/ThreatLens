"use client";

import { MobileSheet, useMobileDaybreak } from "../ui/MobileSheet";
import { useAppearance } from "@/components/Appearance";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { collectCti, getCtiHome, getCtiPosts, getCtiSources, type CtiPost } from "@/lib/api/cti";
import { briefMetrics, CATEGORIES, collectionBlock, CTI_PATH, CTI_VIEWS, ctiPage, ctiTime, ctiView, PRIORITIES, usageLabel, VERIFICATION } from "@/lib/cti";
import { useCtiResource } from "@/hooks/useCtiResource";
import { LoadingRows } from "@/components/ui/Skeleton";
import { DataLocation } from "@/components/ui/DataLocation";
import { useToast } from "@/components/ui/ToastProvider";
import { ApifyCreditCard } from "./ApifyCreditCard";
import { CtiPostCard } from "./CtiPostCard";
import { button, input, panel, CtiError, ctiFailure } from "./shared";

const VIEW_LABELS = { brief: "Daily brief", all: "All Intelligence", ...CATEGORIES, bookmarks: "Bookmarks" };
export function CtiMonitor() {
  const mobile = useMobileDaybreak();
  const day = useAppearance() === "daybreak";
  const params = useSearchParams();
  const router = useRouter();
  const view = ctiView(params.get("view"));
  const query = params.toString();
  const submittedQuery = params.get("q") ?? "";
  const [search, setSearch] = useState(submittedQuery);
  const [confirm, setConfirm] = useState(false);
  const [collecting, setCollecting] = useState(false);
  const [collectionMessage, setCollectionMessage] = useState("");
  const [collectionError, setCollectionError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  const home = useCtiResource(getCtiHome);
  const sources = useCtiResource(getCtiSources);
  const loadPosts = useCallback((signal: AbortSignal) => {
    const current = new URLSearchParams(query);
    const filters = new URLSearchParams({ page: String(ctiPage(current.get("page"))), page_size: "20", hours: current.get("hours") ?? "2160" });
    if (view in CATEGORIES) filters.set("category", view);
    if (view === "bookmarks") filters.set("bookmarked", "true");
    for (const name of ["priority", "verification", "source", "malaysia", "unread"]) if (current.get(name)) filters.set(name, current.get(name)!);
    if (current.get("q")) filters.set("query", current.get("q")!);
    return getCtiPosts(filters.toString(), signal);
  }, [query, view]);
  const archive = useCtiResource(loadPosts, view !== "brief");
  useEffect(() => { setSearch(submittedQuery); }, [submittedQuery]);
  useEffect(() => () => pending.current?.abort(), []);
  function change(name: string, value: string) {
    const next = new URLSearchParams(query);
    if (value) next.set(name, value); else next.delete(name);
    if (name !== "page") next.delete("page");
    router.push(`${CTI_PATH}${next.size ? `?${next}` : ""}`, { scroll: false });
  }
  function submit(event: FormEvent) { event.preventDefault(); change("q", search.trim().slice(0, 200)); }
  const enabledSources = sources.data?.filter(source => source.enabled && !source.removed).length ?? null;
  const blocked = collectionBlock(home.data?.usage, enabledSources);
  async function collect() {
    const controller = new AbortController(); pending.current = controller;
    setConfirm(false); setCollecting(true); setCollectionError(null); setCollectionMessage("");
    try {
      const result = await collectCti(false, controller.signal);
      if (controller.signal.aborted) return;
      const message = result.status === "started" ? "Collection started. Reports will arrive after completion. Use Reload saved reports to check later."
        : result.status === "busy" ? "A collection is already in progress. No new run was requested."
        : result.status === "cooldown" ? "Manual collection is on its 30-minute cooldown."
        : "Collection did not start. Check monitoring settings, source validation and credit usage.";
      setCollectionMessage(message); notify(message, result.status === "started" ? "success" : "warning");
      home.retry(); if (view !== "brief") archive.retry();
    } catch (cause) { if (!controller.signal.aborted) setCollectionError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setCollecting(false); }
  }
  function updatePost(updated: CtiPost) {
    home.setData(prior => prior ? { ...prior, brief: prior.brief.map(post => post.id === updated.id ? updated : post) } : prior);
    archive.setData(prior => {
      if (!prior) return prior;
      const remove = view === "bookmarks" && !updated.is_bookmarked || params.get("unread") === "true" && updated.is_read;
      const present = prior.items.some(post => post.id === updated.id);
      return { ...prior, total: prior.total - (remove && present ? 1 : 0), items: remove ? prior.items.filter(post => post.id !== updated.id) : prior.items.map(post => post.id === updated.id ? updated : post) };
    });
  }
  const read = view === "brief" ? home : archive;
  const records = view === "brief" ? (home.data?.brief ?? []).filter(post => {
    const q = (params.get("q") ?? "").toLowerCase();
    return (!q || (/^cve-\d{4}-\d{4,}$/i.test(q) ? post.cves.includes(q.toUpperCase()) : post.text.toLowerCase().includes(q)))
      && (!params.get("priority") || post.priority === params.get("priority"))
      && (!params.get("verification") || post.verification === params.get("verification"))
      && (!params.get("source") || post.username.toLowerCase() === params.get("source")?.toLowerCase())
      && (params.get("malaysia") !== "true" || post.malaysia_related)
      && (params.get("unread") !== "true" || !post.is_read);
  }) : archive.data?.items ?? [];
  const metrics = briefMetrics(home.data?.brief ?? []);
  const back = `${CTI_PATH}${query ? `?${query}` : ""}`;
  const total = view === "brief" ? records.length : archive.data?.total ?? 0;
  const page = view === "brief" ? 1 : archive.data?.page ?? ctiPage(params.get("page"));
  const hasFilters = ["q", "priority", "verification", "source", "hours", "malaysia", "unread"].some(name => params.has(name));
  const filters = <>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2"><select aria-label="Priority" className={input} value={params.get("priority") ?? ""} onChange={event => change("priority", event.target.value)}><option value="">All priorities</option>{PRIORITIES.map(value => <option key={value} value={value}>{value}</option>)}</select><select aria-label="Verification" className={input} value={params.get("verification") ?? ""} onChange={event => change("verification", event.target.value)}><option value="">All verification states</option>{Object.entries(VERIFICATION).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select><select aria-label="Source" className={input} value={params.get("source") ?? ""} onChange={event => change("source", event.target.value)}><option value="">All sources</option>{sources.data?.map(source => <option key={source.username} value={source.username}>@{source.username}</option>)}</select>{view !== "brief" && view !== "bookmarks" && <select aria-label="Time range" className={input} value={params.get("hours") ?? "2160"} onChange={event => change("hours", event.target.value)}><option value="24">24 hours</option><option value="168">7 days</option><option value="720">30 days</option><option value="2160">90 days</option></select>}</div>
      <div className="flex flex-wrap items-center gap-4 text-sm text-zinc-400"><label className="flex items-center gap-2"><input type="checkbox" checked={params.get("malaysia") === "true"} onChange={event => change("malaysia", event.target.checked ? "true" : "")} />Malaysia mentions</label><label className="flex items-center gap-2"><input type="checkbox" checked={params.get("unread") === "true"} onChange={event => change("unread", event.target.checked ? "true" : "")} />Unread only</label>{hasFilters && <button className="text-sky-300 underline" type="button" onClick={() => router.push(`${CTI_PATH}?view=${view}`, { scroll: false })}>Reset filters</button>}</div>
  </>;
  return <main className="mx-auto min-h-screen max-w-6xl space-y-5 px-4 py-8 sm:py-10">
    <header className="flex flex-wrap items-start justify-between gap-4"><div><p className="text-xs text-zinc-400">Intelligence / CTI Monitor</p><h1 className="mt-1 text-2xl font-semibold text-white">CTI Monitor</h1><p className="mt-2 max-w-2xl text-sm text-zinc-400">Public reporting on vulnerabilities, breaches and ransomware. Claims retain their source and evidence.</p></div><div className="flex flex-wrap gap-2"><Link className={button} href="/settings/cti">Settings</Link><button className={button} type="button" disabled={collecting || !!blocked} aria-describedby="cti-collection-reason" onClick={() => setConfirm(true)}>{collecting ? "Requesting collection…" : "Refresh reports"}</button></div></header>
    <MonitorStatus mobile={mobile} label={home.data ? usageLabel(home.data.usage.status) : "Loading monitoring status…"}>
    <DataLocation kind="Saved to database" detail="Owner-only · 90 days unless bookmarked · Separate from investigation backups" />
    <div className="space-y-2 rounded-lg border border-zinc-800 p-3 text-xs text-zinc-400" role="status"><p className="font-medium text-zinc-200">{home.data ? usageLabel(home.data.usage.status) : "Loading monitoring status…"}</p><p>Last successful collection: {ctiTime(home.data?.usage.last_success_at)} · Next window: {ctiTime(home.data?.usage.next_due_at)}</p><p id="cti-collection-reason">{blocked ?? "Manual collection checks account credit and shares the scheduled result limits."}</p></div>
    </MonitorStatus>
    {confirm && <div className={`${panel} space-y-3`} role="alertdialog" aria-labelledby="cti-start-title"><h2 id="cti-start-title" className="font-medium">Start a live collection?</h2><p className="text-sm text-zinc-400">This consumes Apify credit. Credit and source limits are checked again on the server. No automatic retries run.</p><div className="flex flex-wrap gap-2"><button className={button} type="button" onClick={() => void collect()}>Confirm collection</button><button className={button} type="button" onClick={() => setConfirm(false)}>Cancel</button></div></div>}
    <CtiError error={collectionError} /><p className="text-sm text-sky-300" role="status">{collectionMessage}</p>
    <CtiError error={home.error} retained={!!home.data} retry={home.retry} />
    {home.loading && !home.data ? <LoadingRows rows={1} label="Loading CTI overview" /> : home.data && <div className="cti-highlights grid grid-cols-3 gap-2 sm:gap-3"><Stat label="New reports in 24h" value={Object.values(home.data.counts).reduce((sum, count) => sum + count, 0)} /><Stat label="High priority in brief" value={metrics.high} /><Stat label="CVE IDs in brief" value={metrics.cves} /></div>}
    <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_280px]"><section className="min-w-0 space-y-4" aria-label="CTI reports">
      <nav className="flex flex-wrap gap-2" aria-label="CTI categories">{CTI_VIEWS.map(name => <Link key={name} href={`${CTI_PATH}?${new URLSearchParams({ ...Object.fromEntries([...params].filter(([key]) => key !== "page" && key !== "view")), view: name })}`} scroll={false} aria-current={view === name ? "page" : undefined} className={`${button} ${view === name ? "bg-zinc-800 text-white" : "text-zinc-400"}`}>{VIEW_LABELS[name]}</Link>)}</nav>
      <form onSubmit={submit} className="flex flex-wrap gap-2"><label className="sr-only" htmlFor="cti-search">Search saved CTI reports</label><input className={`${input} flex-1`} id="cti-search" value={search} onChange={event => setSearch(event.target.value)} maxLength={200} placeholder="Search keyword or exact CVE…" /><button className={button} type="submit">Search</button></form>
      {mobile ? <MobileSheet title="Report filters" trigger={hasFilters ? "Filters · Active" : "Filters"}>{filters}</MobileSheet> : day ? <details className="cti-filter-panel"><summary className="day-chip">Filters{hasFilters && " · Active"}</summary>{filters}</details> : filters}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-400"><p role="status">{read.loading ? read.data ? "Updating… Previous results are retained." : "Loading saved reports…" : `${total} ${view === "brief" ? "reports in the daily brief" : "matching reports"}`}</p><button type="button" className={button} disabled={read.loading} onClick={() => { home.retry(); if (view !== "brief") archive.retry(); }}>Reload saved reports</button></div>
      {view === "brief" && <p className="text-xs text-zinc-400">Up to 20 selected reports from the last 24 hours. Filters apply to this brief. Open All Intelligence for the full archive.</p>}
      {view !== "brief" && <CtiError error={archive.error} retained={!!archive.data} retry={archive.retry} />}
      {read.loading && !read.data ? <LoadingRows rows={3} label="Loading saved CTI reports" /> : records.length ? <div className="cti-cards border-t border-zinc-800">{records.map(post => <CtiPostCard key={post.id} post={post} back={back} onChange={updatePost} />)}</div> : !read.error && <div className={`${panel} space-y-2`}><h2 className="font-medium">{view === "bookmarks" ? "No saved bookmarks" : hasFilters ? "No reports match these filters" : "No reports collected yet"}</h2><p className="text-sm text-zinc-400">{view === "bookmarks" ? "Bookmark a report to keep it beyond normal retention." : "Review monitoring setup and sources, or try the full archive. Fewer reports do not imply fewer incidents."}</p><Link className="inline-block text-sm text-sky-300 underline" href="/settings/cti">Review monitoring settings</Link></div>}
      {view !== "brief" && total > 0 && <div className="flex items-center justify-between gap-2"><button className={button} disabled={read.loading || page <= 1} onClick={() => change("page", String(page - 1))}>Previous</button><p className="text-xs text-zinc-400">Page {page} of {Math.max(1, Math.ceil(total / 20))}</p><button className={button} disabled={read.loading || page * 20 >= total} onClick={() => change("page", String(page + 1))}>Next</button></div>}
    </section><aside className="min-w-0 space-y-4">{home.data && <ApifyCreditCard usage={home.data.usage} onChange={usage => home.setData(prior => prior ? { ...prior, usage } : prior)} />}<section className={`${panel} space-y-3`}><h2 className="font-medium">Source coverage</h2><CtiError error={sources.error} retry={sources.retry} /><p className="text-sm text-zinc-400">{sources.data ? `${enabledSources} enabled / ${sources.data.filter(source => !source.removed).length} registered sources` : "Loading source registry…"}</p><p className="text-xs text-zinc-400">Enabled does not mean observed. Result caps may leave sources unchecked. Counts represent reports, not unique incidents.</p><Link href="/settings/cti#sources" className="text-sm text-sky-300 underline">Manage sources</Link></section></aside></div>
  </main>;
}
function Stat({ label, value }: { label: string; value: number }) { return <div className={panel}><p className="text-xs text-zinc-400">{label}</p><p className="mt-2 text-2xl font-semibold tabular-nums text-white">{value}</p></div>; }

function MonitorStatus({ mobile, label, children }: { mobile: boolean; label: string; children: React.ReactNode }) {
  if (!mobile) return <>{children}</>;
  return <details className="mobile-monitor-status">
    <summary>Collection · {label}</summary>
    {children}
  </details>;
}
