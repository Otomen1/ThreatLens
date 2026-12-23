"use client";

import { useEffect, useRef, useState, type RefObject } from "react";
import { DayIcon } from "@/components/DaybreakNav";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { useAppearance, useMobileDaybreak } from "@/components/Appearance";

/** Keep one set of links so docking preserves keyboard focus and semantics. */
export function FeedViewNavigation({ selected, headerRef }: {
  selected: string | null;
  headerRef: RefObject<HTMLElement | null>;
}) {
  const router=useRouter();
  const visits=useRef(new Map<string,{path:string;y:number}>());
  const slotRef = useRef<HTMLDivElement>(null);
  const appearance = useAppearance();
  const mobile = useMobileDaybreak();
  const canDock = appearance === "classic";
  const [placement, setPlacement] = useState({ docked: false, top: 200, left: 32 });

  useEffect(() => {
    if (!canDock) return;
    const desktop = window.matchMedia("(min-width: 1280px)");
    let frame = 0;
    let docked = false;
    const measure = () => {
      frame = 0;
      const slot = slotRef.current;
      const header = headerRef.current;
      if (!slot || !header) return;
      const bottom = header.getBoundingClientRect().bottom;
      const slotBounds = slot.getBoundingClientRect();
      const left = Math.max(16, slotBounds.left - 160);
      // The slot stays in flow; hysteresis avoids flicker near the boundary.
      const distance = slotBounds.bottom - bottom;
      const next = desktop.matches && (docked ? distance < 8 : distance < -8);
      docked = next;
      setPlacement((previous) => previous.docked === next && previous.top === bottom + 16 && previous.left === left
        ? previous : { docked: next, top: bottom + 16, left });
    };
    const schedule = () => { if (!frame) frame = requestAnimationFrame(measure); };
    const observer = new ResizeObserver(schedule);
    if (headerRef.current) observer.observe(headerRef.current);
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);
    desktop.addEventListener("change", schedule);
    schedule();
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
      desktop.removeEventListener("change", schedule);
    };
  }, [headerRef, canDock]);

  const docked = canDock && placement.docked;
  return <div ref={slotRef} className="feed-tabs-slot mt-6 lg:h-[53px]">
    <nav aria-label="Threat Feed views" data-docked={docked}
      style={docked ? { top: placement.top, left: placement.left, maxHeight: `calc(100dvh - ${placement.top + 16}px)` } : undefined}
      className={docked
        ? "feed-side-navigation fixed z-20 flex w-36 flex-col gap-1 overflow-y-auto rounded-xl border border-zinc-800 bg-zinc-950 p-2 shadow-lg"
        : "flex flex-wrap gap-2 border-b border-zinc-800 pb-3"}>
      {( ["news", "vulnerabilities", "poc", "iocs"] as const).map((tab) => <Link key={tab}
        aria-current={selected === tab ? "page" : undefined}
        className={`rounded-lg px-3 py-2 text-sm capitalize focus-visible:outline focus-visible:outline-sky-400 ${selected === tab ? "bg-zinc-800 text-white" : "text-zinc-400 hover:bg-zinc-900"}`}
        aria-label={mobile && tab === "vulnerabilities" ? "Vulnerabilities" : mobile && tab === "poc" ? "PoC & Tools" : undefined}
        onNavigate={event=>{
          if(!selected || selected===tab || location.pathname!=="/threat-feed" || location.search.includes("view=")) return;
          if(selected!=="poc"){
            const query=new URLSearchParams(location.search);
            query.set("tab",selected);
            visits.current.set(selected,{path:location.pathname+"?"+query,y:scrollY});
          }
          const prior=visits.current.get(tab);
          if(!prior) return;
          event.preventDefault();
          window.dispatchEvent(new CustomEvent("feed:resume",{detail:{tab,y:prior.y}}));
          router.push(prior.path,{scroll:false});
        }}
        href={`/threat-feed?tab=${tab}`}>{appearance === "daybreak" && <DayIcon name={({news:"feed", vulnerabilities:"shield",poc:"tools",iocs:"list"} as const)[tab]}/>}{mobile && tab === "poc" ? "Tools" : mobile && tab === "vulnerabilities" ? "CVEs" : tab === "poc" ? "PoC & Tools" : tab === "iocs" ? (mobile ? "IOCs" : "IOC Reports") : tab === "news" ? "News" : "Vulnerabilities"}</Link>)}
    </nav>
  </div>;
}
