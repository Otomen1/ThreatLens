"use client";

import Link from "next/link";
import { FilterSummary } from "@/components/ui/FilterSummary";
import { DataLocation } from "@/components/ui/DataLocation";
import { useToast } from "@/components/ui/ToastProvider";
import { readPreferences, writePreferences } from "@/lib/experiencePreferences";
import { useMemo, useState } from "react";

import { BatchPreviewPanel } from "@/components/batch/BatchPreviewPanel";
import { BatchResultRow } from "@/components/batch/BatchResultRow";
import { saveInvestigation, type BatchPreviewResponse } from "@/lib/api";
import { detectionEligible, downloadText, providerCounts, riskLabel, rowsToCsv } from "@/lib/batch";
import { entityLabel } from "@/lib/investigation";
import type { BatchRow } from "@/hooks/useBatchInvestigation";

interface Props {
  preview: BatchPreviewResponse;
  rows: BatchRow[];
  setRows: React.Dispatch<React.SetStateAction<BatchRow[]>>;
  running: boolean;
  timestamp: string;
  onStart: (entities: BatchPreviewResponse["entities"]) => void;
  onRetry: (indexes: number[]) => void;
  onCancel: () => void;
  onClear: () => void;
}

export function BatchWorkspace({ preview, rows, setRows, running, timestamp, onStart, onRetry, onCancel, onClear }: Props) {
  const { notify } = useToast();
  const [pending, setPending] = useState(preview.entities);
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const [risk, setRisk] = useState("all");
  const [type, setType] = useState("all");
  const [special, setSpecial] = useState("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(() => readPreferences().pageSize);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const filtered = useMemo(() => rows.map((row, index) => ({ row, index })).filter(({ row }) => {
    const summary = row.investigation?.investigation_summary;
    if (risk !== "all" && (!summary || riskLabel(summary.posture).toLowerCase() !== risk)) return false;
    if (type !== "all" && row.entity.type !== type) return false;
    if ((special === "completed" || special === "failed") && row.state !== special) return false;
    if (special === "eligible" && (!row.investigation || !detectionEligible(row.investigation))) return false;
    return true;
  }), [rows, risk, type, special]);
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const pageItems = filtered.slice((page - 1) * pageSize, page * pageSize);
  const completed = rows.filter((row) => row.state === "completed").length;
  const failed = rows.filter((row) => row.state === "failed").length;
  const cancelled = rows.filter(row => row.state === "cancelled").length;
  const measured = rows.flatMap(row => row.state === "completed" && row.investigation?.new_requests != null
    ? [row.investigation.new_requests] : []);
  const queued = rows.filter((row) => row.state === "queued").length;
  const active = rows.filter((row) => row.state === "running").length;
  const selected = rows.map((row, index) => ({ row, index })).filter(({ row }) => row.selected && row.state === "completed" && row.investigation);
  const filterOptions: [string, string, (value: string) => void][] = [["risk", risk, setRisk], ["type", type, setType], ["state", special, setSpecial]];

  function updateSelection(indexes: number[], selectedValue: boolean) {
    setRows((current) => current.map((row, index) => indexes.includes(index) && row.state === "completed" ? { ...row, selected: selectedValue } : row));
  }

  async function saveSelected() {
    if (saving) return;
    setSaving(true);
    let added = 0; let existing = 0; let failures = 0;
    for (const { row, index } of selected) {
      if (!row.investigation) continue;
      if (row.savedId) { existing += 1; continue; }
      if (row.saveUnconfirmed) { failures += 1; continue; }
      try {
        const record = await saveInvestigation({
          title: `${entityLabel(row.entity.type)}: ${row.entity.value}`,
          investigation_type: row.entity.type,
          investigation_summary: row.investigation.investigation_summary,
          investigation_snapshot: row.investigation,
          detection_package: row.generatedPackage,
        });
        setRows((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, savedId: record.id } : item));
        added += 1;
      } catch { failures += 1; setRows((current) => current.map((item, itemIndex) => itemIndex === index ? { ...item, saveUnconfirmed: true } : item)); }
    }
    setNotice(`${added} added, ${existing} already saved, ${failures} failed.`);
    notify(`${added} investigations saved; ${failures} saves unconfirmed.`, failures ? "error" : "success");
    setSaving(false);
  }

  function exportJson() {
    downloadText("threatlens-batch.json", JSON.stringify({ format: "threatlens-batch", version: 1, exported_at: new Date().toISOString(), items: selected.map(({ row }) => ({ entity: row.entity, status: row.state, error_code: row.errorCode, investigation: row.investigation })) }, null, 2), "application/json");
    notify("Batch JSON exported.");
  }

  function exportCsv() {
    notify("Batch CSV exported.");
    downloadText("threatlens-batch.csv", rowsToCsv(selected.map(({ row }) => {
      const investigation = row.investigation!;
      const summary = investigation.investigation_summary;
      const providers = providerCounts(investigation);
      return { value: row.entity.normalized_value, type: row.entity.type, state: row.state, posture: summary.posture, confidence: summary.overall_confidence.score, findings: summary.findings.length, successfulProviders: providers.successful, failedProviders: providers.failed, conflict: investigation.threat_intelligence.agreement?.conflicted ?? false, errorCode: row.errorCode };
    })), "text/csv;charset=utf-8");
  }

  if (preview.requires_confirmation && rows.length === 0) {
    return <BatchPreviewPanel preview={preview} pending={pending} onRemove={(index) => setPending((current) => current.filter((_, itemIndex) => itemIndex !== index))} onStart={() => onStart(pending)} onCancel={onClear} />;
  }

  return <section className="batch-results w-full max-w-5xl mt-10 space-y-4" aria-label="Batch IOC results">
    <DataLocation kind="Browser-local" detail="Recovery lasts 24 hours; only explicitly saved investigations enter Workspace." /><div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4"><div className="flex flex-wrap items-center gap-3"><h2 className="text-lg font-semibold text-white">Batch results</h2><span className="text-sm text-zinc-400" role="status" aria-live="polite">{completed} of {rows.length} completed · {active} running · {failed} failed · {queued} queued{cancelled > 0 && " · " + cancelled + " cancelled"}</span><div className="ml-auto flex gap-2">{running && <button onClick={onCancel} className="rounded-lg border border-red-500/40 px-3 py-1.5 text-xs text-red-300">Cancel remaining</button>}{failed > 0 && <button disabled={running || !rows.some(row => row.state === "failed" && row.retryable)} onClick={() => onRetry(rows.flatMap((row, index) => row.state === "failed" && row.retryable ? [index] : []))} className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-200 disabled:opacity-40">Retry failed</button>}<button onClick={onClear} className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-400">Clear</button></div></div><p className="mt-2 text-xs text-zinc-500">{preview.supported} found · {preview.duplicates} duplicates removed · {preview.invalid} invalid candidates · about {preview.estimated_ti_requests} TI requests (estimate)</p>{measured.length > 0 && <p className="mt-1 text-xs">{measured.reduce((a,b) => a + b, 0)} new requests across {measured.length} completed results with usage data</p>}<div role="progressbar" aria-label="Rows finished" aria-valuenow={completed + failed + cancelled} aria-valuemin={0} aria-valuemax={rows.length} className="mt-3 h-1.5 overflow-hidden rounded bg-zinc-800"><div className="h-full bg-emerald-500 transition-all" style={{ width: `${rows.length ? ((completed + failed + cancelled) / rows.length) * 100 : 0}%` }} /></div></div>
    <div className="batch-states" role="group" aria-label="Quick status filters">
      {["all", "completed", "failed"].map(state =>
        <button key={state} type="button" aria-pressed={special === state} onClick={() => { setSpecial(state); setPage(1); }}>
          {state} · {state === "all" ? rows.length : state === "completed" ? completed : failed}
        </button>)}
    </div>
    <div className="batch-filters flex flex-wrap gap-2"><select aria-label="Filter by risk" value={risk} onChange={(event) => { setRisk(event.target.value); setPage(1); }} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm"><option value="all">All risks</option>{["unknown", "low", "medium", "high", "critical"].map((value) => <option key={value}>{value}</option>)}</select><select aria-label="Filter by IOC type" value={type} onChange={(event) => { setType(event.target.value); setPage(1); }} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm"><option value="all">All IOC types</option>{Array.from(new Set(rows.map((row) => row.entity.type))).map((value) => <option key={value} value={value}>{value}</option>)}</select><select aria-label="Filter batch state" value={special} onChange={(event) => { setSpecial(event.target.value); setPage(1); }} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm"><option value="all">All results</option><option value="completed">Completed rows</option><option value="failed">Failed rows</option><option value="eligible">Detection eligible</option></select><select aria-label="Rows per page" value={pageSize} onChange={(event) => { setPageSize(Number(event.target.value)); writePreferences({ pageSize: Number(event.target.value) }); setPage(1); }} className="rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm"><option value="50">50 rows</option><option value="10">10 rows</option><option value="20">20 rows</option></select><button onClick={() => setExpanded(new Set(filtered.map(({ index }) => index)))} className="rounded-lg border border-zinc-800 px-3 py-2 text-xs">Expand all</button><button onClick={() => setExpanded(new Set())} className="rounded-lg border border-zinc-800 px-3 py-2 text-xs">Collapse all</button></div>
    <FilterSummary filters={filterOptions.flatMap(([key, value, setter]) => value === "all" ? [] : [{ key, label: key, value, remove: () => { setter("all"); setPage(1); } }])} reset={() => { setRisk("all"); setType("all"); setSpecial("all"); setPage(1); }} />
    {selected.length > 0 && <div data-pinned-header className="sticky top-16 z-10 ui-action-toolbar rounded-xl border border-sky-500/30 bg-zinc-950/95 p-3 shadow-xl"><span className="mr-auto text-sm text-sky-200">{selected.length} selected</span><div className="ui-toolbar-actions"><button disabled={saving} onClick={saveSelected} className="rounded-lg bg-sky-600 px-3 py-2 text-xs text-white">Save selected</button><button onClick={exportJson} className="rounded-lg border border-zinc-700 px-3 py-2 text-xs">Export JSON</button><button onClick={exportCsv} className="rounded-lg border border-zinc-700 px-3 py-2 text-xs">Export CSV</button></div></div>}
    {rows.some((row) => row.saveUnconfirmed) && <p role="alert" className="text-amber-300">Some saves could not be confirmed. <Link href="/workspace" className="underline">Inspect Workspace</Link> before trying another create request. <button className="underline" onClick={() => setRows((current) => current.map((row) => ({ ...row, saveUnconfirmed: false })))}>I checked; allow another save</button></p>}{notice && <div role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-sm text-emerald-200"><p>{notice}</p><div className="mt-1 flex flex-wrap gap-3">{rows.flatMap((row) => row.savedId ? [<Link key={row.savedId} href={`/workspace/${row.savedId}`} className="underline">View {row.entity.normalized_value}</Link>] : [])}</div></div>}
    <div className="flex gap-2 text-xs"><button onClick={() => updateSelection(pageItems.map(({ index }) => index), true)} className="underline text-zinc-300">Select current page</button><button onClick={() => updateSelection(rows.map((_, index) => index), true)} className="underline text-zinc-300">Select all completed</button><button onClick={() => updateSelection(rows.map((_, index) => index), false)} className="underline text-zinc-500">Clear selection</button></div>
    <div className="space-y-2">{pageItems.map(({ row, index }) => <BatchResultRow key={`${row.entity.type}-${row.entity.normalized_value}`} row={row} index={index} expanded={expanded.has(index)} running={running} timestamp={timestamp} onSaved={(id) => setRows((current) => current.map((item, i) => i === index ? { ...item, savedId: id } : item))} onPackage={(pkg) => setRows((current) => current.map((item, i) => i === index ? { ...item, generatedPackage: pkg } : item))} onSelect={(selectedValue) => updateSelection([index], selectedValue)} onRetry={() => onRetry([index])} onToggle={() => setExpanded((current) => { const next = new Set(current); if (next.has(index)) next.delete(index); else next.add(index); return next; })} />)}</div>
    <div className="flex items-center justify-center gap-3 text-sm"><button disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="disabled:opacity-30">Previous</button><span className="text-zinc-500">Page {page} of {pages}</span><button disabled={page >= pages} onClick={() => setPage((value) => value + 1)} className="disabled:opacity-30">Next</button></div>
  </section>;
}
