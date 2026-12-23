"use client";

import { reversible } from "@/lib/feedUndo";
import Link from "next/link";
import { useEffect, useState, type ReactNode } from "react";
import { savedFeed, saveFeedBookmark, type SavedKind } from "@/lib/feedBookmarks";
import { NEWS_REGIONS, NEWS_REGION_DETAILS, newsHref } from "@/lib/newsFeed";
import type { FeedHomeResponse } from "@/lib/api/threatFeed";
import { useToast } from "@/components/ui/ToastProvider";
import { FeedDate } from "./FeedExperience";

import { FeedRefreshHelp } from "./FeedUi";

// Read the shared bookmark list once per panel, rather than once per row.
export function useRowBookmarks(kind: SavedKind, enabled: boolean) {
  const [saved, setSaved] = useState(new Set<string>());
  const { notify } = useToast();
  useEffect(() => {
    if (!enabled) return;
    const sync = () => setSaved(new Set(savedFeed().filter(b => b.kind === kind).map(b => b.id)));
    sync();
    window.addEventListener("feed-bookmarks", sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener("feed-bookmarks", sync);
      window.removeEventListener("storage", sync);
    };
  }, [kind, enabled]);
  return function renderBookmark({ id, title }: { id: string; title: string }) {
    const active = saved.has(id);
    const label = (active ? "Remove bookmark for " : "Bookmark ") + title;
    return <button type="button" className="story-save" aria-label={label} title={label} aria-pressed={active}
      onClick={() => {
        try {
          const {value:next,undo} = reversible("saved",()=>saveFeedBookmark(kind, id, title));
          notify(next ? "Bookmark saved in this browser." : "Bookmark removed.","success",next?undefined:undo);
        } catch { notify("Could not change the bookmark in this browser.", "error"); }
      }}>
      <svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill={active ? "currentColor" : "none"}
        stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round"><path d="M6 3h12v18l-6-4-6 4z" /></svg>
    </button>;
  };
}

export function RefreshMenu({ actions }: { actions: ReactNode }) {
  return <details className="day-refresh">
    <summary className="feed-control" aria-label="Refresh options">↻ Refresh ▾</summary>
    <div>{actions}<FeedRefreshHelp /></div>
  </details>;
}

export function NewsSidebar({ home, params, categories, hours }: {
  home: FeedHomeResponse; params: URLSearchParams; categories: ReactNode; hours: string;
}) {
  const { summary, sections } = home;
  return <aside className="news-sidebar">
    <section className="story-activity" aria-label="News activity">
      <h2>Last 24 hours</h2>
      <div className="flex gap-6">
        <div><b>{NEWS_REGIONS.reduce((sum, key) => sum + summary.regions[key].recent, 0)}</b>New stories</div>
        <div><b>{summary.new_iocs}</b>Reported entities</div>
      </div>
    </section>
    <section className="day-briefing">
      <div className="flex items-center justify-between"><h2>By region</h2><small>{hours === "24" ? "24 hours" : Number(hours) / 24 + " days"}</small></div>
      {NEWS_REGIONS.map(key => <Link key={key} href={newsHref(key, params)}>
        {NEWS_REGION_DETAILS[key].label}<span>{sections[key].total} →</span>
      </Link>)}
    </section>
    {categories}

  </aside>;
}

export function ActivitySummary({ counts }: { counts: number[] }) {
  const icons = [
    "M12 2l9 4v5q0 7-9 11-9-4-9-11V6z M9 12l2 2 4-5",
    "M2 12Q12-3 22 12Q12 27 2 12M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
    "M12 3L2 20h20z M12 9v4m0 3v.2",
  ];
  return <section className="day-metrics" aria-label="Vulnerability activity">
    {["CVEs published", "Zero-day reports", "New CISA KEV entries"].map((label, index) =>
      <div key={label}>
        <svg aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="1.7"
          strokeLinecap="round" strokeLinejoin="round" fill="none"><path d={icons[index]} /></svg>
        <span><b>{counts[index]}</b>{label} · 24h</span>
      </div>)}
  </section>;
}

export function CollectionTime({ value }: { value: string | null }) {
  return <span className="collection-time">{value ? <>Last refresh <FeedDate value={value} relative /></> : "Not refreshed yet"}</span>;
}
