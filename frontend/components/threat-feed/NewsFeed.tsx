"use client";

import { refreshBadge } from "@/lib/phone";
import { useAppearance, useMobileDaybreak } from "@/components/Appearance";
import { NewsSidebar, CollectionTime } from "./DaybreakFeed";
import Link from "next/link";
import { SplitReader } from "./SplitReader";
import { markFeedRead } from "@/lib/feedDisplay";
import { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { useFeedParams, useFeedReady } from "./FeedPanelContext";
import { NewsTable } from "./NewsTable";
import { refreshFeed, type FeedRegion, type FeedSourceOption } from "@/lib/api/threatFeed";
import { useToast } from "@/components/ui/ToastProvider";
import { SearchLoading } from "@/components/ui/SearchLoading";
import { FeedToolbar } from "./FeedToolbar";
import { useNewsFeedData } from "@/hooks/useNewsFeedData";
import { NEWS_CATEGORIES, NEWS_PAGE_SIZE, NEWS_REGIONS, NEWS_REGION_DETAILS, NEWS_TOPICS, latestNews, newsHref, validNewsSource } from "@/lib/newsFeed";
import { clearNewsRegionCache } from "@/lib/newsRegionCache";
import { markRegionSeen } from "@/lib/threatFeedState";
import { useFeedSelection } from "@/hooks/useFeedSelection";
import { FeedBulkActions } from "./FeedBulkActions";
import { Interests } from "./NewsPersonal";
import { readInterests, personalize } from "@/lib/newsInterests";
import { FeedBrief } from "./FeedBrief";
import { FeedStats, FeedNotice, FeedRefreshHelp } from "./FeedUi";
import { FeedDate } from "./FeedExperience";

function FeedSkeleton({ regional }: { regional: boolean }) {
  return <div className="space-y-6">
    <SearchLoading label="Loading threat feed…" />
    <div aria-hidden="true" className="space-y-6 animate-pulse">
      {!regional && <div className="grid gap-3 sm:grid-cols-3">{[0, 1, 2].map((value) => <div key={value} className="h-24 rounded-xl border border-zinc-800 bg-zinc-900" />)}</div>}
      <div className="h-20 rounded-2xl border border-zinc-800 bg-zinc-900" />
      <div className="overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/60"><div className="h-12 border-b border-zinc-800 bg-zinc-900" /><div className="space-y-px">{Array.from({ length: 10 }, (_, row) => <div key={row} className="h-12 bg-zinc-900/70" />)}</div></div>
    </div>
  </div>;
}

function NewsRange({ hours, update }: { hours: string; update: (key: string, value: string) => void }) {
  return <select aria-label="Time range" value={hours} onChange={(event) => update("hours", event.target.value)} className="col-span-2 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm md:col-span-1"><option value="24">24 hours</option><option value="168">7 days</option><option value="720">30 days</option></select>;
}

const publisherKey = "threatlens.news.favoriteSources.v1";

function PublisherFilter({ source, sources, update }: {
  source: string; sources: FeedSourceOption[]; update: (key: string, value: string) => void;
}) {
  const [favorites, setFavorites] = useState<string[]>([]);
  const [error, setError] = useState(false);
  useEffect(() => {
    try {
      const raw: unknown = JSON.parse(localStorage.getItem(publisherKey) ?? "[]");
      if (Array.isArray(raw)) setFavorites(raw.filter(id => typeof id === "string" && validNewsSource(id)).slice(0, 50));
    } catch { /* Filtering works without browser storage. */ }
  }, []);
  const favorite = favorites.includes(source);
  const selected = sources.find(item => item.id === source);
  const ordered = [...sources].sort((a, b) =>
    Number(favorites.includes(b.id)) - Number(favorites.includes(a.id)) || a.name.localeCompare(b.name));
  function toggle() {
    const next = favorite ? favorites.filter(id => id !== source) : [source, ...favorites].slice(0, 50);
    try {
      localStorage.setItem(publisherKey, JSON.stringify(next));
      setFavorites(next);
      setError(false);
    } catch { setError(true); }
  }
  return <div className="flex min-w-0 flex-wrap gap-1">
    <select aria-label="News source" value={source} onChange={event => update("source", event.target.value)}
      className="min-w-0 flex-1 rounded-lg border border-zinc-700 bg-zinc-950 px-2 py-2 text-sm">
      <option value="">All sources</option>
      {source && !selected && <option value={source}>Current source: {source}</option>}
      {ordered.map(item => <option key={item.id} value={item.id}>{favorites.includes(item.id) ? "\u2605 " : ""}{item.name}</option>)}
    </select>
    {selected && <button type="button" className="feed-control min-w-10" aria-pressed={favorite}
      aria-label={"Favorite " + selected.name} title={favorite ? "Remove favorite" : "Pin publisher to top on this browser"}
      onClick={toggle}>{favorite ? "\u2605" : "\u2606"}</button>}
    {error && <span role="status" className="w-full text-xs">Could not save favorite on this browser.</span>}
  </div>;
}

function NewsFilters({ query, topic, source, sources, hours, update }: { query: string; topic: string; source: string; sources: FeedSourceOption[]; hours: string; update: (key: string, value: string) => void }) {
  const day = useAppearance() === "daybreak";
  return <div className="grid grid-cols-2 gap-3 xl:grid-cols-[minmax(180px,1fr)_160px_180px_130px]">
    <input aria-label="Search threat feed" value={query} onChange={(event) => update("query", event.target.value)} placeholder="Search news titles, summaries, or sources…" className="col-span-2 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm outline-none focus:border-sky-500 md:col-span-1" />
    <select aria-label="Topic" value={topic} onChange={(event) => update("topic", event.target.value)} className="rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-sm"><option value="">All topics</option>{NEWS_TOPICS.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}</select>
    <PublisherFilter source={source} sources={sources} update={update} />
    {!day && <NewsRange hours={hours} update={update} />}
  </div>;
}

export default function NewsFeed({ region }: { region?: FeedRegion }) {
  const params = useFeedParams();
  const router = useRouter();
  const { notify } = useToast();
  const category = region ? undefined : NEWS_CATEGORIES.find(({ id }) => id === params.get("category"));
  const categoryRegion = category ? NEWS_REGIONS.find((value) => value === params.get("region")) : undefined;
  const day = useAppearance() === "daybreak";
  const mobile = useMobileDaybreak();
  const paginated = Boolean(region || category);
  const query = params.get("query") ?? "";
  const source = validNewsSource(params.get("source"));
  const topic = NEWS_TOPICS.includes(params.get("topic") ?? "") ? params.get("topic")! : "";
  const sort = region && params.get("sort") === "oldest" ? "oldest" : "newest";
  const hours = ["24", "168", "720"].includes(params.get("hours") ?? "") ? params.get("hours")! : "168";
  const page = Math.min(10000, Math.max(1, Math.floor(Number(params.get("page")) || 1)));
  const { home, listing, loading, slow, status, setStatus, load, previousFilters } = useNewsFeedData(region ?? categoryRegion, query, topic, Number(hours), page, sort, source, category?.id);
  useEffect(()=>{
    if(home && !paginated && !query && !topic && !source && hours==="168" && !previousFilters)
      refreshBadge(latestNews(home).map(item=>item.id));
  },[home,paginated,query,topic,source,hours,previousFilters]);
  const homeParams = new URLSearchParams(params.toString());
  homeParams.delete("category");
  homeParams.delete("region");
  const savedHomeFilters = params.get("home_filters");
  const returnParams = savedHomeFilters === null ? homeParams : new URLSearchParams(savedHomeFilters);
  returnParams.delete("category");
  const previousCategory = useRef<string | undefined>(undefined);
  const categoryHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (category && previousCategory.current !== category.id) {
      categoryHeading.current?.focus();
      previousCategory.current = category.id;
    } else if (!category && home && previousCategory.current) {
      document.getElementById(`news-category-${previousCategory.current}`)?.focus();
      previousCategory.current = undefined;
    }
  }, [category, home]);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  const viewKey = JSON.stringify({ region, category: category?.id, categoryRegion, query, topic, source, hours, page, sort });
  const currentView = useRef(viewKey);
  useEffect(() => { currentView.current = viewKey; }, [viewKey]);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => { if (region && listing) markRegionSeen(region); }, [region, listing]);
  const ready = Boolean(home || listing);
  useFeedReady(ready || !loading);
  const update = (key: string, value: string) => {
    const next = new URLSearchParams(params.toString());
    value ? next.set(key, value) : next.delete(key);
    if (key !== "page") next.delete("page");
    router.replace(newsHref(region, next, true), { scroll: false });
  };
  async function refresh() {
    const refreshingView = currentView.current;
    setBusy(true); setStatus("Refreshing sources… Current reports remain available.");
    try {
      const result = await refreshFeed();
      if (!mounted.current || refreshingView !== currentView.current) return;
      if (result.status === "cooldown") {
        setStatus(`Refresh is cooling down. Existing reports remain available.${result.next_refresh_at ? ` Next eligible: ${new Date(result.next_refresh_at).toLocaleString()}.` : ""}`);
        notify("Threat Feed refresh is cooling down.", "warning");
      } else if (result.status === "failed") {
        setStatus("Sources could not be refreshed. Existing reports are unchanged.");
        notify("Threat Feed sources are unavailable; existing reports were kept.", "warning");
      } else {
        clearNewsRegionCache();
        const updated = await load(true);
        if (mounted.current && updated && refreshingView === currentView.current) {
          setStatus(`${result.items_added} new items collected.`);
          notify(`Threat Feed updated: ${result.items_added} new item${result.items_added === 1 ? "" : "s"}.`);
        }
      }
    } catch {
      if (mounted.current && refreshingView === currentView.current) { setStatus("Refresh could not be started. Existing reports are unchanged."); notify("Threat Feed refresh failed; existing reports were kept.", "error"); }
    } finally { if (mounted.current) setBusy(false); }
  }
  const title = category?.label ?? (region ? `${NEWS_REGION_DETAILS[region].label} reports` : "Latest 10 news");
  const categories = (<section aria-labelledby="browse-news-categories" className="space-y-2">
          <h2 id="browse-news-categories" className="text-sm font-semibold">Browse categories</h2>
          <div className="grid grid-cols-3 gap-2 lg:grid-cols-7">{NEWS_CATEGORIES.map(({ id, label, icon }) => {
            const next = new URLSearchParams(homeParams);
            next.set("category", id);
            next.set("home_filters", homeParams.toString());
            return <Link id={`news-category-${id}`} key={id} href={newsHref(undefined, next)} className="flex aspect-square min-h-16 min-w-0 flex-col items-center justify-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 p-2 text-center text-xs font-medium hover:border-sky-500/50 focus-visible:outline focus-visible:outline-sky-400 max-lg:last:col-span-3 max-lg:last:aspect-auto">
              <span aria-hidden="true" className="text-lg text-sky-400">{icon}</span>{label}
            </Link>;
          })}</div>
        </section>);
  const expanded = params.get("stories") === "10";
  const reverse = params.get("order") === "oldest";
  const allItems = paginated ? listing?.items ?? [] : home ? latestNews(home) : [];
  const [values,setValues]=useState<string[]>([]);
  useEffect(()=>{setValues(readInterests());},[]);
  const personal = !paginated && params.get("priority")==="personal" && !!values.length;
  const pool = home ? NEWS_REGIONS.flatMap(r=>home.sections[r].items) : allItems;
  const sources = home?.source_options?.length ? home.source_options : [...new Map(pool.map(i=>[i.source_id,{id:i.source_id,name:i.source_name}])).values()];
  const candidates = [...new Map(pool.map(item=>[item.id,item])).values()]
    .sort((a,b)=>Date.parse(b.published_at)-Date.parse(a.published_at)||b.id.localeCompare(a.id));
  const ordered = personal ? personalize(reverse?[...candidates].reverse():candidates,values).slice(0,10)
    : day && !paginated && reverse ? [...allItems].reverse() : allItems;
  const [reading,setReading]=useState("");
  const trigger=useRef<HTMLElement|null>(null);
  const close=useCallback(()=>{
    setReading("");
    trigger.current?.focus({preventScroll:true});
  },[]);
  useEffect(()=>{
    const wide=matchMedia("(min-width:1160px)");
    const onResize=()=>{if(!wide.matches)setReading("");};
    wide.addEventListener("change",onResize);
    return ()=>wide.removeEventListener("change",onResize);
  },[]);
  const read=(id:string,element:HTMLElement)=>{
    trigger.current=element;
    markFeedRead("news",id);
    setReading(id);
  };
  const limited = day && !paginated && ordered.length > 5 && !expanded;
  const items = limited ? ordered.slice(0, 5) : ordered;
  const article=day&&!paginated && items.find(item=>item.id===reading);
  const total = paginated ? listing?.total ?? 0 : home ? NEWS_REGIONS.reduce((count, value) => count + home.sections[value].total, 0) : 0;
  const displayedPage = listing?.page ?? page;
  const selection = useFeedSelection(viewKey + (personal ? JSON.stringify(values) : "") + (day && !paginated && reverse ? ":reversed" : ""), items);
  const selectionPaused = loading || previousFilters;
  const actions = <><button data-reload-saved disabled={busy || loading} onClick={() => void load(true)} className="feed-control feed-control-primary">Reload saved data</button><button disabled={busy} onClick={() => void refresh()} className="feed-control">{busy ? "Refreshing sources…" : "Refresh sources"}</button></>;
  return <main data-list-ready={ready} className="feed-page min-h-screen px-4"><div className="mx-auto max-w-6xl space-y-5">
    {category && <div className="space-y-3"><Link data-phone-back href={newsHref(undefined, returnParams)} className="text-sm text-sky-300 hover:underline">← Back to latest news</Link><h2 ref={categoryHeading} tabIndex={-1} className="text-2xl font-semibold">{category.label} articles</h2></div>}
    {region && <div className="space-y-3"><Link data-phone-back className="text-sm text-sky-300 hover:underline focus-visible:outline focus-visible:outline-sky-400" href={newsHref(undefined, params)}>← Back to News</Link><h2 className="text-2xl font-semibold">{NEWS_REGION_DETAILS[region].label} news</h2><p className="text-sm text-zinc-500">10 reports per page. Regional placement is not proof of targeting.</p></div>}
    {!ready && slow && <p role="status" className="text-sm text-zinc-400">Loading is taking longer than usual. This read will stop after 12 seconds.</p>}
    {!ready ? loading ? day ? <SearchLoading label="Loading stories…" /> : <FeedSkeleton regional={paginated} /> : <div role="alert" className="rounded-xl border border-zinc-800 p-6 text-sm text-zinc-400"><p>{status}</p><button onClick={() => void load()} className="mt-3 rounded-lg border border-zinc-700 px-3 py-2">Retry loading feed</button></div> : <>
      {!day && home && <FeedStats label="News activity" items={[{ label: "New in 24 hours", value: Object.values(home.summary.regions).reduce((sum, value) => sum + value.recent, 0) }, { label: "Source-reported entities", value: home.summary.new_iocs }, { label: "Last refresh", value: home.summary.last_refreshed_at ? <FeedDate value={home.summary.last_refreshed_at} relative /> : "Not refreshed yet", compact: true }]} />}
      <div className={day && home ? article?"story-layout split-open":"story-layout" : undefined}>
      <section className="space-y-4" aria-label="News listing">
        {home && home.summary.source_errors>0 && <FeedNotice warning>{home.summary.source_errors} sources reported errors. Saved stories remain available. Open collection coverage for details.</FeedNotice>}
        {home && !paginated && <FeedBrief refresh={home.summary.last_refreshed_at ?? undefined} />}
        <FeedToolbar table="news" region={region} actions={actions} mobileQuick={<>{day && home && !paginated && <div className="day-regions">
          <Link className="phone-all" aria-current="page" href={newsHref(undefined, params)}>All</Link>
          {(mobile ? (["malaysia", "southeast_asia", "global"] as const) : NEWS_REGIONS).map(key =>
            <Link key={key} href={newsHref(key, params)} aria-label={NEWS_REGION_DETAILS[key].label + " · " + home.sections[key].total}>
              {mobile && key === "southeast_asia" ? "SEA" : NEWS_REGION_DETAILS[key].label}
              {!mobile && <b>{home.sections[key].total}</b>}
            </Link>)}
        </div>}</>} quick={day && <>
          {!paginated && <><h2 className="mr-auto">{personal?"For you":"Latest stories"}</h2>
            <select aria-label={personal?"Sort matching stories":"Sort latest ten stories"} value={reverse ? "oldest" : "newest"} onChange={event => update("order", event.target.value)} className="feed-control">
              <option value="newest">Newest first</option><option value="oldest">{personal?"Oldest first within matches":"Oldest of latest 10"}</option>
            </select></>}
          <NewsRange hours={hours} update={update} />
        </>}><NewsFilters query={query} topic={topic} source={source} sources={home?.source_options ?? listing?.source_options ?? []} hours={hours} update={update} /></FeedToolbar>
        {category && <label className="flex items-center gap-3 text-sm">Region<select value={categoryRegion ?? ""} onChange={(event) => update("region", event.target.value)} className="feed-control"><option value="">All regions</option>{NEWS_REGIONS.map((value) => <option key={value} value={value}>{NEWS_REGION_DETAILS[value].label}</option>)}</select></label>}
        {!day && <FeedRefreshHelp />}
        {home && source && <p className="text-xs text-zinc-500">Activity cards cover all sources; reports below match your selected publisher.</p>}
        <FeedNotice warning={/Could not|failed|timed out|cooling|rate-limited/.test(status)}>{status || previousFilters ? <>{previousFilters && "Previous filter results · "}{status}{slow && " This is taking longer than usual. Loading will stop after 12 seconds."}</> : null}</FeedNotice>
        {!loading && /Could not|timed out|rate-limited/.test(status) && <button className="rounded-lg border border-zinc-700 px-3 py-2 text-sm focus-visible:outline focus-visible:outline-sky-400" onClick={() => void load(true)}>Retry loading feed</button>}
        {!day && !paginated && categories}
        {home && !paginated && <Interests active={personal} select={v=>update("priority",v?"personal":"")} values={values} save={setValues} sources={sources}/>}
        <div className={day ? "story-selection" : undefined}>
          <FeedBulkActions key={viewKey} kind="news" items={items} selection={selection} disabled={selectionPaused} />
          {day && home && <CollectionTime value={home.summary.last_refreshed_at} />}
        </div>
        <NewsTable readingId={article?article.id:undefined} onRead={day&&!paginated?read:undefined} pool={pool} key={personal?"personal":"latest"} featured={day && !article && !paginated && !reverse && items.length > 0} title={title} items={items} total={total} showRegion={!region} offset={paginated ? (displayedPage - 1) * NEWS_PAGE_SIZE : 0} rowSelection={{ selection, disabled: selectionPaused }} />
        {limited && <button className="story-more" onClick={() => update("stories", "10")}>Show {ordered.length - 5} more ↓</button>}
      </section>
      {article ? <SplitReader key={article.id} item={article} pool={pool} close={close}/> : day && home && <NewsSidebar home={home} params={params} categories={categories} hours={hours} />}
      </div>
      {home && !day && <section aria-labelledby="browse-news-regions" className="space-y-3"><h2 id="browse-news-regions" className="text-lg font-semibold">Browse by region</h2><div className="grid gap-3 md:grid-cols-3">{NEWS_REGIONS.map((value) => <Link key={value} href={newsHref(value, params)} className="group rounded-xl border border-zinc-800 bg-zinc-900 p-5 transition-colors hover:border-sky-500/50 focus-visible:outline focus-visible:outline-sky-400"><div className="flex items-center justify-between gap-3"><h3 className="font-medium"><span aria-hidden="true" className="mr-2 text-sky-400">{NEWS_REGION_DETAILS[value].icon}</span>{NEWS_REGION_DETAILS[value].label}</h3><span aria-hidden="true" className="text-sky-400">→</span></div><p className="mt-2 text-xs text-zinc-400">{home.sections[value].total} matching reports</p><p className="mt-3 text-xs text-sky-300">Browse news</p></Link>)}</div></section>}
      {paginated && <nav aria-label={category ? "Category news pagination" : "Regional news pagination"} className="feed-pagination"><button className="feed-control" disabled={page <= 1 || loading} onClick={() => update("page", String(page - 1))}>Previous</button><span>Page {page} of {Math.max(1, Math.ceil(total / NEWS_PAGE_SIZE))}</span><button className="feed-control" disabled={page * NEWS_PAGE_SIZE >= total || loading} onClick={() => update("page", String(page + 1))}>Next</button></nav>}
    </>}
  </div></main>;
}
