"use client";
import { useMobileDaybreak } from "@/components/Appearance";
import { useHiddenSections } from "./PhonePreferences";
import { useAppearance } from "@/components/Appearance";
import { DayIcon } from "@/components/DaybreakNav";
import { TopicArt } from "@/components/threat-feed/TopicArt";
import Link from "next/link";
import { useEffect, useState } from "react";
import { getWorkspaceStartSummary, type WorkspaceStartSummary } from "@/lib/api/workspace";
import { readFeedHomeCache } from "@/lib/threatFeedCache";
import { latestNews } from "@/lib/newsFeed";
import { getFeedHome, type FeedItem } from "@/lib/api/threatFeed";
import { useSessionIdentity } from "@/hooks/useSessionIdentity";
import { LoadingRows } from "@/components/ui/Skeleton";
import { SearchLoading } from "@/components/ui/SearchLoading";
export function StartPanel() {
  const mobile = useMobileDaybreak();
  const {hidden} = useHiddenSections();
  const day = useAppearance() === "daybreak";
  const owner = useSessionIdentity();
  const [personal, setPersonal] = useState<{ owner: string; data: WorkspaceStartSummary } | null>(null);
  const [news, setNews] = useState<FeedItem[] | null>(null);
  const [privateError, setPrivateError] = useState(false);
  const [feedError, setFeedError] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    const cached = readFeedHomeCache({ hours: 168, limit_per_region: 10 });
    const headlines = cached?.freshness === "fresh" ? latestNews(cached.response).slice(0, 3) : [];
    if (headlines.length === 3) {
      setNews(headlines);
      setFeedError(false);
      return;
    }
    void getFeedHome({ limit_per_region: 3 }, { signal: controller.signal }).then((r) => { if (!r.sections) throw new Error("Invalid feed response"); if (!controller.signal.aborted) { setNews(Object.values(r.sections).flatMap((s) => s.items).sort((a, b) => b.published_at.localeCompare(a.published_at)).slice(0, 3)); setFeedError(false); } }).catch(() => { if (!controller.signal.aborted) setFeedError(true); });
    return () => controller.abort();
  }, [attempt]);
  useEffect(() => {
    setPersonal(null); setPrivateError(false);
    if (!owner) return;
    const controller = new AbortController();
    void getWorkspaceStartSummary(controller.signal).then((data) => { if (!Array.isArray(data.recent)) throw new Error("Invalid start response"); if (!controller.signal.aborted) setPersonal({ owner, data }); }).catch(() => { if (!controller.signal.aborted) setPrivateError(true); });
    return () => controller.abort();
  }, [owner, attempt]);
  const data = personal?.owner === owner ? personal.data : null;
  if (day) return <section className="day-start" aria-label="Start here">
    {owner && data && !(mobile && hidden.includes("Overview")) && <div className="day-overview">
      <div className="day-heading"><h2>Your workspace</h2><Link href="/dashboard">View dashboard →</Link></div>
      <div className="day-counts">
        {([
          ["/workspace", "folder", "Saved checks", data.investigations],
          ["/cases", "case", "Open cases", data.open_cases],
          ["/detections", "shield", "Draft rules", data.draft_detections],
        ] as const).map(([href, icon, label, count]) => <Link key={href} href={href}>
          <span className="day-icon"><DayIcon name={icon} /></span>
          <span>{label}<b>{count ?? "—"}</b></span>
        </Link>)}
      </div>
    </div>}
    <div hidden={mobile && hidden.includes("Recent checks")}>
      <div className="day-heading"><h2>Recent checks</h2>{owner && <Link href="/workspace">View all →</Link>}</div>
      <div className="day-card">
        {!owner ? <div className="day-welcome">
          <DayIcon name="folder" /><h3>Pick up where you left off</h3>
          <p>Sign in to open saved investigations, review rules and manage cases.</p>
          <Link href="/login">Sign in →</Link>
        </div> : data ? <>
          {data.recent.map(record => <Link className="day-row" key={record.id} href={"/workspace/" + encodeURIComponent(record.id)}>
            <span className="day-icon"><DayIcon name="folder" /></span>
            <div><b>{record.title}</b><small>Updated {dateLabel(record.updated_at)}</small></div>
            <span className="day-status">{record.status.replaceAll("_", " ")}</span>
          </Link>)}
          {!data.recent.length && data.availability.workspace && <p>No saved checks yet. Choose Save after a search to keep your result here.</p>}
          {Object.entries(data.availability).filter(([, available]) => !available).map(([name]) =>
            <p key={name}>{name} information unavailable. You can still search.</p>)}
          {data.provider_issues.map(issue => <p key={issue.provider} className="text-amber-300">
            {issue.provider} · {issue.code.replaceAll("_", " ")} <Link href="/dashboard">Diagnostics →</Link>
          </p>)}
        </> : privateError ? <p role="status">Saved checks unavailable.</p> : <SearchLoading label="Loading recent checks…" />}
      </div>
    </div>
    <div hidden={mobile && hidden.includes("Latest stories")}>
      <div className="day-heading"><h2>Latest stories</h2><Link href="/threat-feed">Open feed →</Link></div>
      <div className="day-card">
        {news ? news.length ? news.map(item => <Link className="day-row day-story" key={item.id} href={"/threat-feed/" + encodeURIComponent(item.id)}>
          <TopicArt item={item} />
          <div><small>{item.source_name} · {dateLabel(item.published_at)}</small><b>{item.title}</b></div>
        </Link>) : <p>No collected reports yet.</p> : feedError ? <p role="status">Feed highlights unavailable.</p> : <SearchLoading label="Loading latest stories…" />}
      </div>
    </div>
    {(privateError || feedError) && <button className="text-sky-300 underline" onClick={() => setAttempt(a => a + 1)}>Retry start panel</button>}
  </section>;
  return <section aria-label="Start here" className="space-y-4 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5 text-sm">
    <h2 className="font-medium text-white">Start here</h2>
    {!owner ? <p className="text-zinc-400"><Link href="/login" className="underline">Sign in</Link> to continue saved work. Searching never saves an investigation automatically.</p> : data ? <>
      <p className="text-xs text-zinc-400">{data.investigations ?? "Unavailable"} investigations · {data.draft_detections ?? "Unavailable"} draft rules · {data.open_cases ?? "Unavailable"} open cases</p>
      <ul className="space-y-2">{data.recent.map((r) => <li key={r.id}><Link className="text-sky-300 hover:underline focus-visible:outline" href={`/workspace/${encodeURIComponent(r.id)}`}>Continue: {r.title}</Link></li>)}</ul>
      {!data.recent.length && data.availability.workspace && <p className="text-zinc-500">No saved work yet. Search an indicator, then choose Save.</p>}
      {Object.entries(data.availability).filter(([, available]) => !available).map(([name]) => <p key={name} className="text-amber-300">{name} information unavailable; searching is unaffected.</p>)}
      {data.provider_issues.map((issue) => <p key={issue.provider} className="text-amber-300">{issue.provider}: {issue.code.replaceAll("_", " ")} · <Link href="/dashboard">Diagnostics</Link></p>)}
    </> : privateError ? <p role="status">Saved-work overview unavailable.</p> : <LoadingRows rows={2} label="Loading saved work" />}
    <h3 className="text-zinc-300">Recent threat reports</h3>
    {news ? <ul className="space-y-2">{news.map((item) => <li key={item.id}><Link className="text-zinc-400 hover:text-sky-300 focus-visible:outline" href={`/threat-feed/${encodeURIComponent(item.id)}`}>{item.title}</Link></li>)}{!news.length && <li className="text-zinc-500">No collected reports yet.</li>}</ul> : feedError ? <p>Feed highlights unavailable.</p> : <LoadingRows rows={2} label="Loading feed highlights" />}
    {(privateError || feedError) && <button className="text-sky-300 underline" onClick={() => setAttempt((a) => a + 1)}>Retry start panel</button>}
  </section>;
}

function dateLabel(value: string) {
  const date = new Date(value);
  return Number.isFinite(date.getTime())
    ? date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
    : "Date unavailable";
}
