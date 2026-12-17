"use client";

import { MobileSheet, useMobileDaybreak } from "../ui/MobileSheet";
import { DayIcon } from "../DaybreakNav";
import { useFeedParams } from "./FeedPanelContext";
import { RefreshMenu } from "./DaybreakFeed";
import type { ReactNode } from "react";
import type { FeedRegion } from "@/lib/api/threatFeed";
import type { FeedTable } from "@/lib/feedDisplay";
import { FeedFilters } from "./FeedFilters";
import { FeedPresets } from "./FeedPresets";
import { FeedTableControls } from "./FeedExperience";

/** Primary filters stay visible; optional presentation controls share one disclosure. */
export function FeedToolbar({ table, region, children, actions, quick, mobileQuick }: { mobileQuick?: ReactNode; quick?: ReactNode; table: FeedTable; region?: FeedRegion; children: ReactNode; actions?: ReactNode }) {
  const mobile = useMobileDaybreak();
  const view = table === "news" ? "news" : table === "vulnerability" ? "vulnerabilities" : "iocs";
  const params = useFeedParams();
  const active = (table === "news" ? ["query", "topic", "source"] : view === "iocs" ? ["query", "kind", "vendor", "hours", "sort"] : ["query", "source"])
    .filter(name => params.get(name)).length;
  const secondary = <>
    {children}
    <FeedFilters newsRegion={region} />
    <FeedPresets view={view} region={region} />
    <FeedTableControls table={table} />
  </>;
  if (quick && mobile) return <section aria-label="Feed toolbar" className="day-toolbar mobile-toolbar">
    {mobileQuick ?? quick}
    <MobileSheet title="Filters" label={active ? "Filters (" + active + ")" : "Filters"} trigger={<><DayIcon name="settings"/>{active || null}</>}>
      <div className="day-filters"><div className="space-y-3">
        {mobileQuick != null && quick}
        {secondary}
      </div></div>
    </MobileSheet>
    <RefreshMenu actions={actions} />
  </section>;
  if (quick) return <section aria-label="Feed toolbar" className="day-toolbar">
    {table === "news" && mobileQuick}
    {quick}
    <details className="day-filters">
      <summary className="feed-control">Filters{active > 0 ? " (" + active + ")" : ""} ▾</summary>
      <div className="space-y-3">{secondary}</div>
    </details>
    <RefreshMenu actions={actions} />
  </section>;
  return <section aria-label="Feed toolbar" className="feed-toolbar space-y-3 rounded-xl border border-zinc-800 bg-zinc-900/60 p-3 sm:p-4">
    {children}
    <div className="flex flex-wrap items-start justify-between gap-3">
      <FeedFilters newsRegion={region} />
      <details className="feed-more-options min-w-0 text-xs text-zinc-300">
        <summary className="feed-interactive cursor-pointer rounded-lg border border-zinc-700 px-3 py-2 hover:bg-zinc-800 focus-visible:outline focus-visible:outline-sky-400">More options</summary>
        <div className="mt-3 space-y-3"><FeedPresets view={view} region={region} /><FeedTableControls table={table} /></div>
      </details>
      {actions && <div className="ml-auto flex flex-wrap items-start gap-2">{actions}</div>}
    </div>
  </section>;
}
