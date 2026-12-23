"use client";

import { reversible } from "@/lib/feedUndo";
import { useToast } from "../ui/ToastProvider";
import { Coverage } from "./NewsPersonal";
import { markFeedReadMany } from "@/lib/feedDisplay";
import { useReadingList } from "./Reader";
import { useAppearance, useMobileDaybreak } from "@/components/Appearance";
import { MobileSheet } from "../ui/MobileSheet";
import { CopyButton } from "../ui/CopyButton";
import { TopicArt } from "./TopicArt";
import { useRowBookmarks } from "./DaybreakFeed";
import Link from "next/link";
import { TargetingBadge } from "./FeedFilters";
import type { CSSProperties } from "react";
import type { FeedItem } from "@/lib/api/threatFeed";
import { NEWS_REGION_DETAILS } from "@/lib/newsFeed";
import { FeedDate, ReadDot, useFeedDisplay } from "./FeedExperience";
import { PreviewButton } from "./FeedPreview";
import { FeedRowCheckbox, type FeedRowSelection } from "./FeedBulkActions";
import { FeedBadge, FeedSeverityBadge } from "./FeedBadge";

export function NewsTable({ onRead,readingId,title, items, pool = items, total, offset = 0, rowSelection, showRegion = true, featured = false }: { onRead?:(id:string,trigger:HTMLElement)=>void; readingId?:string; pool?: FeedItem[]; featured?: boolean; title: string; items: FeedItem[]; total: number; offset?: number; rowSelection?: FeedRowSelection; showRegion?: boolean }) {
  const { display, reading } = useFeedDisplay();
  const show = (key: string) => !display.hidden.news?.includes(key);
  const {notify} = useToast();
  function markOne(id: string) {
    try { const {value,undo}=reversible("read",()=>markFeedReadMany("news",[id])); notify(value.marked?"Marked as read.":"Already read.","success",value.marked?undo:undefined); }
    catch { notify("Unable to save reading state.","error"); }
  }
  const {remember} = useReadingList();
  const day = useAppearance() === "daybreak";
  const mobile = useMobileDaybreak();
  const bookmark = useRowBookmarks("news", day);
  if (day) return <section className="story-list" data-featured={featured && !mobile} role="table" aria-label={title}>
    {!items.length && <p className="p-6 text-sm">No matching reports yet.</p>}
    {items.map((item, index) => <article data-reading={item.id===readingId} data-story={mobile ? item.id : undefined} key={item.id} role="row" data-density={display.density}>
      <div role="cell">{mobile ? <MobileSheet hold title="Story actions" className="phone-art" label={"Actions for " + item.title} trigger={<TopicArt item={item} />}>
        <p className="mb-4 font-semibold">{item.title}</p>
        <div className="flex flex-wrap gap-2">
          <CopyButton value={item.url} label="Copy source link" className="feed-control" />
          <CopyButton value={item.title} label="Copy headline" className="feed-control" />
          <button data-mark-one className="feed-control" onClick={() => markOne(item.id)}>Mark read</button>
          {bookmark(item)}
        </div>
      </MobileSheet> : <TopicArt item={item} />}</div>
      <div role="cell" className="min-w-0 flex-1">
        {!mobile && featured && index === 0 && <span className="day-kicker">Latest story</span>}
        <div className="story-meta">
          {!mobile && show("category") && <span className="story-topic" data-topic={item.topic}>{item.topic.replaceAll("_", " ")}</span>}
          {show("source") && <span>{item.source_name}</span>}
          {show("age") && <FeedDate value={item.published_at} relative />}
          {showRegion && <span>{NEWS_REGION_DETAILS[item.region].label}</span>}
          {show("severity") && item.severity && <FeedSeverityBadge severity={item.severity} />}
        </div>
        <Link onNavigate={() => remember(items.map(story => story.id), items.map(story => story.title))} className="story-title" data-read={reading.has("news:" + item.id)} href={"/threat-feed/" + encodeURIComponent(item.id)}>
          <ReadDot kind="news" id={item.id} />{item.title}
        </Link>
        {onRead && <button className="beside" aria-pressed={readingId===item.id} onClick={e=>onRead(item.id,e.currentTarget)}>{readingId===item.id?"Reading":"Read beside list"} <span aria-hidden>↗</span></button>}
        {mobile && show("category") && <span className="story-topic" data-topic={item.topic}>{item.topic.replaceAll("_", " ")}</span>}
        <TargetingBadge evidence={item.targeting_evidence} /><Coverage item={item} pool={pool}/>
      </div>
      <div role="cell" className="story-actions">
        {rowSelection && <FeedRowCheckbox {...rowSelection} id={item.id} title={item.title} />}
        {bookmark(item)}<PreviewButton kind="news" id={item.id} title={item.title} />
      </div>
    </article>)}
  </section>;
  const grid = ["24px", "minmax(220px,1fr)", show("source") ? "130px" : "", show("age") ? "80px" : "", show("category") ? "110px" : "", show("severity") ? "80px" : "", "36px"].filter(Boolean).join(" ");
  const spacing = display.density === "comfortable" ? "py-5" : "py-3";
  return <section style={{ "--feed-grid": grid } as CSSProperties} className="feed-news-list overflow-hidden rounded-xl border border-zinc-800 bg-zinc-950">
    <header className="flex items-center justify-between border-b border-zinc-800 bg-zinc-900 px-4 py-3"><h2 className="text-sm font-semibold text-zinc-100">{title}</h2><span className="text-xs tabular-nums text-zinc-400">{total} matching</span></header>
    {items.length === 0 ? <p className="p-8 text-center text-sm text-zinc-500">No matching reports yet.</p> : <div className="overflow-x-auto"><div role="table" aria-label={title}>
      <div role="row" className="feed-news-row hidden gap-3 border-b border-zinc-800 px-4 py-2 text-xs text-zinc-400 md:grid"><span role="columnheader">#</span><span role="columnheader">Title</span>{show("source") && <span role="columnheader">Source</span>}{show("age") && <span role="columnheader">Age</span>}{show("category") && <span role="columnheader">Category</span>}{show("severity") && <span role="columnheader">Severity</span>}<span aria-hidden="true" /></div>
      <ol className="divide-y divide-zinc-800/80">{items.map((item, index) => <li key={item.id} role="row" className={`feed-news-row content-auto grid gap-3 px-4 ${spacing} text-xs transition-colors hover:bg-zinc-800/35 md:items-center`}>
        <span role="cell" className="hidden tabular-nums text-zinc-400 md:block">{offset + index + 1}</span>
        <div role="cell" className="feed-news-title-cell min-w-0"><div className="flex items-start gap-1">{rowSelection && <FeedRowCheckbox {...rowSelection} id={item.id} title={item.title} />}<div className="min-w-0 flex-1"><div className="flex items-start gap-1"><ReadDot kind="news" id={item.id} /><Link title={item.title} className={`feed-title-clamp feed-interactive text-sm leading-6 ${reading.has(`news:${item.id}`) ? "font-normal text-zinc-300" : "font-semibold text-zinc-100"} hover:text-sky-300`} href={`/threat-feed/${item.id}`}>{item.title}</Link></div><TargetingBadge evidence={item.targeting_evidence} /><Coverage item={item} pool={pool}/>{showRegion && <span className="mt-1 inline-flex"><FeedBadge>{NEWS_REGION_DETAILS[item.region].label}</FeedBadge></span>}</div></div></div>
        {show("source") && <div role="cell" className="flex justify-between gap-3 text-zinc-400 md:block"><span className="text-zinc-400 md:hidden">Source</span><span className="truncate">{item.source_name}</span></div>}
        {show("age") && <div role="cell" className="flex justify-between gap-3 text-zinc-400 md:block"><span className="text-zinc-400 md:hidden">Age</span><FeedDate value={item.published_at} relative /></div>}
        {show("category") && <div role="cell" className="flex justify-between gap-3 md:block"><span className="text-zinc-400 md:hidden">Category</span><FeedBadge>{item.topic.replaceAll("_", " ")}</FeedBadge></div>}
        {show("severity") && <div role="cell" className="flex justify-between gap-3 md:block"><span className="text-zinc-400 md:hidden">Severity</span><FeedSeverityBadge severity={item.severity} /></div>}
        <div role="cell" className="justify-self-end"><PreviewButton kind="news" id={item.id} title={item.title} /></div>
      </li>)}</ol>
    </div></div>}
  </section>;
}
