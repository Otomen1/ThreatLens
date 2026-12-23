"use client";
import Link from "next/link";
import type { CSSProperties } from "react";
import { vendors, type IocReportList, type IocIndicatorList } from "@/lib/api/iocReports";
import { defang } from "@/lib/iocReports";
import { FEED_COLUMNS } from "@/lib/feedDisplay";
import { FeedDate, ReadDot, useFeedDisplay } from "./FeedExperience";
import { PreviewButton } from "./FeedPreview";
import { TargetingBadge } from "./FeedFilters";
import { FeedRowCheckbox, type FeedRowSelection } from "./FeedBulkActions";
import { FeedBadge } from "./FeedBadge";

export function IocTable({ reports, indicators, rowSelection }: { reports: IocReportList | null; indicators: IocIndicatorList | null; rowSelection?: FeedRowSelection }) {
  const { display, reading } = useFeedDisplay();
  const table = reports ? "ioc" : "indicators";
  const show = (key: string) => !display.hidden[table]?.includes(key);
  const columns = Object.entries(FEED_COLUMNS[table]).filter(([key]) => show(key));
  const style = { "--feed-grid": `minmax(0,2fr) ${columns.map(() => "minmax(0,1fr)").join(" ")}` } as CSSProperties;
  const row = `feed-news-row grid gap-3 px-4 ${display.density === "comfortable" ? "py-6" : "py-4"} text-xs`;
  return <div role="table" data-reports={!!reports} aria-label="IOC reports" className="feed-table divide-y divide-zinc-800" style={style}>
    <div role="row" className="feed-news-row hidden gap-3 bg-zinc-900 px-4 py-3 text-xs text-zinc-400 md:grid"><span role="columnheader">{reports ? "Report / source file" : "Indicator"}</span>{columns.map(([key, label]) => <span role="columnheader" key={key}>{label}</span>)}</div>
    {reports ? reports.items.map((item) => <div role="row" key={item.id} className={row}>
      <div role="cell" className="feed-row-title"><svg className="report-folder" aria-hidden="true" width="36" height="36" viewBox="0 0 24 24"><path d="M3 6Q3 4 5 4h5l3 3h6q2 0 2 2v9q0 2-2 2H5q-2 0-2-2Z" stroke="currentColor" strokeWidth="1.5" fill="none"/></svg><div className="min-w-0 flex-1"><div className="flex items-start gap-1">{rowSelection && <FeedRowCheckbox {...rowSelection} id={item.id} title={item.title} />}<ReadDot kind="ioc" id={item.id} /><Link title={item.title} className={`feed-title-clamp feed-interactive text-sm leading-6 ${reading.has(`ioc:${item.id}`) ? "font-normal text-zinc-300" : "font-semibold text-zinc-100"} hover:text-sky-300`} href={`/threat-feed/ioc-reports/${item.id}`}>{item.title}</Link></div><TargetingBadge evidence={item.targeting_evidence} /><p title={item.path} className="mt-1 truncate text-zinc-400">{item.path}</p></div><PreviewButton kind="ioc" id={item.id} title={item.title} /></div>
      {show("vendor") && <div role="cell" className="text-zinc-400">{vendors[item.vendor as keyof typeof vendors] ?? item.vendor}</div>}
      {show("dates") && <div role="cell" className="text-zinc-400"><p>Published: <FeedDate value={item.published_at} /></p><p>Updated: <FeedDate value={item.activity_at} /></p></div>}
      {show("count") && <div role="cell" className="space-y-1 text-zinc-300"><p>{item.indicator_count} IOCs</p>{item.withdrawn && <FeedBadge>Withdrawn</FeedBadge>}{item.warnings.length > 0 && <FeedBadge tone="high">Coverage warning</FeedBadge>}</div>}
    </div>) : indicators?.items.map((item) => <div role="row" key={item.id} className={row}>
      <div role="cell" className="break-all font-mono">{defang(item.value)}</div>
      {show("type") && <div role="cell"><FeedBadge>{item.type}</FeedBadge></div>}
      {show("vendor") && <div role="cell">{item.vendors.map((v) => vendors[v as keyof typeof vendors] ?? v).join(", ")}</div>}
      {show("reports") && <div role="cell" className="space-y-2">{item.reports.map((report) => <div key={report.id}><Link className="block text-sky-300" href={`/threat-feed/ioc-reports/${report.id}`}>{report.title}</Link><PreviewButton kind="ioc" id={report.id} title={report.title} /></div>)}</div>}
    </div>)}
  </div>;
}
