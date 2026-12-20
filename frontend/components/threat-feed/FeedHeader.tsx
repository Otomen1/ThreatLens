"use client";

import { useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { DayIcon } from "../DaybreakNav";
import { MobileSheet, useMobileDaybreak } from "../ui/MobileSheet";
import { FeedSearchBox } from "./FeedWorkflow";

export function FeedHeader({ headerRef, children }: { children?: ReactNode; headerRef: RefObject<HTMLElement | null> }) {
  const mobile = useMobileDaybreak();
  const params = useSearchParams();
  const subview = params.get("view") === "saved" || params.get("view") === "search";
  const [compact, setCompact] = useState(false);
  const slot = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    let frame = 0;
    let isCompact = false;
    const measure = () => {
      frame = 0;
      const next = isCompact ? scrollY >= 64 : scrollY > 96;
      isCompact = next; setCompact(next);
    };
    const schedule = () => { if (!frame) frame = requestAnimationFrame(measure); };
    const reserveExpandedSpace = () => {
      if (headerRef.current?.dataset.compact === "false" && slot.current) slot.current.style.height = `${headerRef.current.getBoundingClientRect().height}px`;
    };
    reserveExpandedSpace();
    const observer = new ResizeObserver(reserveExpandedSpace);
    if (headerRef.current) observer.observe(headerRef.current);
    window.addEventListener("scroll", schedule, { passive: true });
    schedule();
    return () => { cancelAnimationFrame(frame); observer.disconnect(); window.removeEventListener("scroll", schedule); };
  }, [headerRef]);
  return <div ref={slot} className="feed-header-slot">
    <header ref={headerRef} data-pinned-header data-compact={compact} aria-label="Threat Feed search controls" className="fixed inset-x-0 top-14 z-30 border-b border-zinc-800 bg-zinc-950">
      <div className={`threat-feed-frame px-4 ${compact ? "py-3" : "py-4 sm:py-6"}`}>
        {mobile && subview && <Link className="phone-return" href="/threat-feed" data-phone-back><DayIcon name="right"/>Feed</Link>}
        {mobile && !subview && !compact && <Link href="/" className="phone-brand"><DayIcon name="search" />ThreatLens</Link>}
        <h1 className={`${compact ? "text-lg" : "text-3xl"} font-semibold`}>Threat Feed</h1>
        {mobile ? <div className="mobile-feed-tools">
          <MobileSheet key={params.toString()} title="Search the feed" focusSearch trigger={<DayIcon name="search" />}>
            <FeedSearchBox compact searchOnly />
          </MobileSheet>
          <Link aria-current={params.get("view") === "saved" ? "page" : undefined} aria-label="Saved stories" href="/threat-feed?view=saved"><DayIcon name="save" /></Link>
        </div> : <FeedSearchBox compact={compact} />}
      </div>
      {children && <div className="threat-feed-frame day-tabs">{children}</div>}
    </header>
  </div>;
}
