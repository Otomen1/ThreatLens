"use client";
import { useRef, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { FeedParamsContext, FeedReadyContext, type FeedTab } from "./FeedPanelContext";
import NewsFeed from "./NewsFeed";
import { VulnerabilityFeed } from "./VulnerabilityFeed";
import dynamic from "next/dynamic";
import { useAppearance } from "@/components/Appearance";
import { SearchLoading } from "@/components/ui/SearchLoading";
import type { FeedRegion } from "@/lib/api/threatFeed";

const IocFeed = dynamic(() => import("./IocFeed").then(m => m.IocFeed), {
  loading: () => <SearchLoading label="Opening IOC reports…" />,
});
const PocFeed = dynamic(() => import("./PocFeed").then(m => m.PocFeed), {
  loading: () => <SearchLoading label="Opening PoC & Tools…" />,
});

export function FeedPanels({ selected, newsRegion }: { selected: FeedTab; newsRegion?: FeedRegion }) {
  const params = useSearchParams();
  const key = params.toString();
  const [snapshots, setSnapshots] = useState<Partial<Record<FeedTab, string>>>({ [selected]: key });
  const [readyTab, setVisible] = useState<FeedTab>(selected);
  const done = useCallback((tab: FeedTab) => { if (tab === selected) setVisible(tab); }, [selected]);
  useEffect(() => { setSnapshots((previous) => previous[selected] === key ? previous : { ...previous, [selected]: key }); }, [selected, key]);
  const immediate = useAppearance() === "daybreak" && (selected === "news" || selected === "vulnerabilities");
  const visible = immediate ? selected : readyTab;
  const resume=useRef<{tab:string;y:number}|null>(null);
  useEffect(()=>{
    const remember=(e:Event)=>{resume.current=(e as CustomEvent).detail;};
    window.addEventListener("feed:resume",remember);
    return ()=>window.removeEventListener("feed:resume",remember);
  },[]);
  useEffect(()=>{
    const target=resume.current;
    if(!target || target.tab!==visible || visible!==selected) return;
    const frame=requestAnimationFrame(()=>{
      window.scrollTo({top:target.y,behavior:"instant"});
      resume.current=null;
    });
    return ()=>cancelAnimationFrame(frame);
  },[visible,selected]);
  const [offline, setOffline] = useState(false);
  useEffect(() => {
    const disconnect = () => setOffline(true);
    const reconnect = () => {
      if (!offline) return;
      setOffline(false);
      if (selected !== visible || !["news","vulnerabilities"].includes(selected)) return;
      document.querySelector<HTMLButtonElement>("[data-feed-active] [data-reload-saved]:not(:disabled)")?.click();
    };
    if (!navigator.onLine) disconnect();
    window.addEventListener("offline",disconnect);
    window.addEventListener("online",reconnect);
    return () => {
      window.removeEventListener("offline",disconnect);
      window.removeEventListener("online",reconnect);
    };
  },[selected,visible,offline]);
  const previous = visible !== selected;
  const tabs = new Set<FeedTab>([...Object.keys(snapshots) as FeedTab[], selected]);
  return <>
    {offline && <p className="offline-notice" role="status">Offline · Showing available data. Live updates are paused.</p>}
    {previous && <p role="status" className="mx-auto max-w-6xl px-4 pt-4 text-xs text-amber-200">Previous view · Loading {selected === "iocs" ? "IOC reports" : selected === "poc" ? "PoC & Tools" : selected}… Actions are paused until the selected view is ready.</p>}
    {[...tabs].map((tab) => <div key={tab} data-feed-active={tab === selected && tab === visible ? "" : undefined} hidden={tab !== visible} inert={previous && tab === visible} className={tab === visible ? "ui-panel-enter" : undefined}>
      <FeedParamsContext.Provider value={new URLSearchParams(tab === selected ? key : snapshots[tab])}>
        <FeedReadyContext.Provider value={{ tab, done }}>
          {tab === "news" ? <NewsFeed region={newsRegion} /> : tab === "vulnerabilities" ? <VulnerabilityFeed /> : tab === "iocs" ? <IocFeed /> : <PocFeed />}
        </FeedReadyContext.Provider>
      </FeedParamsContext.Provider>
    </div>)}
  </>;
}
