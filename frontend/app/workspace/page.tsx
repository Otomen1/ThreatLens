"use client";

import { LoadingRows } from "@/components/ui/Skeleton";
import { WorkPreview } from "@/components/experience/WorkPreview";
import { WorkHeader, WorkFilters } from "@/components/experience/WorkHeader";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import {
  deleteInvestigation,
  listInvestigations,
  type WorkspaceListItem,
  type WorkspaceStatus,
} from "@/lib/api";
import { entityLabel, severityClasses, severityLabel } from "@/lib/investigation";
import { FilterSummary } from "@/components/ui/FilterSummary";
import { useListFilters } from "@/hooks/useListFilters";

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; items: WorkspaceListItem[] };

const STATUS_OPTIONS: { value: WorkspaceStatus | ""; label: string }[] = [
  { value: "", label: "All statuses" },
  { value: "open", label: "Open" },
  { value: "in_progress", label: "In Progress" },
  { value: "closed", label: "Closed" },
  { value: "archived", label: "Archived" },
];

const SEVERITY_OPTIONS = [
  { value: "", label: "All severities" },
  { value: "4", label: "Critical" },
  { value: "3", label: "High" },
  { value: "2", label: "Medium" },
  { value: "1", label: "Low" },
  { value: "0", label: "Informational" },
];

const FILTERS = { q: [], status: STATUS_OPTIONS.map((item) => item.value), severity: SEVERITY_OPTIONS.map((item) => item.value) };

export default function WorkspacePage() {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [updating, setUpdating] = useState(false);
  const [readError, setReadError] = useState("");
  const { filters: { q: query, status, severity }, update, hydrated } = useListFilters(FILTERS);
  const setQuery = (value: string) => update("q", value);
  const setStatus = (value: string) => update("status", value);
  const setSeverity = (value: string) => update("severity", value);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setUpdating(true); setReadError("");
    setState((previous) => previous.kind === "ready" ? previous : { kind: "loading" });
    try {
      const res = await listInvestigations(
        {
          q: query.trim() || undefined,
          status: (status as WorkspaceStatus) || undefined,
          severity: severity === "" ? undefined : Number(severity),
        },
        controller.signal,
      );
      if (!Array.isArray(res?.investigations)) throw new Error("Saved checks could not be read.");
      if (!controller.signal.aborted) setState({ kind: "ready", items: res.investigations });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted) return;
      const message = err instanceof Error ? err.message : "Could not reach the service.";
      setReadError(message);
      setState((previous) => previous.kind === "ready" ? previous : { kind: "error", message });
    } finally {
      if (!controller.signal.aborted) setUpdating(false);
    }
  }, [query, status, severity]);

  const hasFilters = Boolean(query || status || severity);

  useEffect(() => {
    if (hydrated) void load();
    return () => abortRef.current?.abort();
  }, [load, hydrated]);

  async function handleDelete(id: string) {
    if (!confirm("Delete this saved investigation? This cannot be undone.")) return;
    try {
      await deleteInvestigation(id);
      setState((prev) =>
        prev.kind === "ready"
          ? { kind: "ready", items: prev.items.filter((item) => item.id !== id) }
          : prev,
      );
    } catch {
      // A failed delete just leaves the row in place; the user can retry.
    }
  }

  return (
    <main data-list-ready={hydrated && state.kind === "ready" && !updating} className="min-h-screen px-4 py-10 sm:py-14">
      <div className="w-full max-w-4xl mx-auto space-y-6">
        <WorkHeader>
          <Link href="/" className="text-xs text-zinc-500 hover:text-zinc-300 transition-colors">
            ← Back to Search
          </Link>
          <h1 className="text-2xl font-semibold text-white tracking-tight mt-1">
            Investigation Workspace
          </h1>
          <p className="text-zinc-500 text-sm mt-1">
            Saved investigations — stored in the configured database, searchable, and filterable.
            Nothing here is recomputed; every record is a snapshot of a completed investigation.
          </p>
        </WorkHeader>

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            placeholder="Search title, summary, tags…"
            aria-label="Search saved investigations"
            className="flex-1 min-w-[180px] bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-white placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
          />
          <WorkFilters>
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value as WorkspaceStatus | "")}
              aria-label="Filter by status"
              className="bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-zinc-300 focus:outline-none focus:border-zinc-600"
            >
              {STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              aria-label="Filter by severity"
              className="bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-zinc-300 focus:outline-none focus:border-zinc-600"
            >
              {SEVERITY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </WorkFilters>
        </div>
        <FilterSummary filters={[
          ...(query.trim() ? [{ key: "query", label: "Search", value: query, remove: () => setQuery("") }] : []),
          ...(status ? [{ key: "status", label: "Status", value: status, remove: () => setStatus("") }] : []),
          ...(severity ? [{ key: "severity", label: "Severity", value: severityLabel(Number(severity)), remove: () => setSeverity("") }] : []),
        ]} reset={() => { setQuery(""); setStatus(""); setSeverity(""); }} />

        {state.kind === "ready" && state.items.length > 0 && <WorkspaceSummary items={state.items} />}
        {updating && state.kind === "ready" && <p role="status" className="text-xs text-zinc-500">Updating saved records… Previous rows remain visible.</p>}
        {readError && state.kind === "ready" && <p role="alert" className="text-sm text-amber-200">{readError} Previous rows retained; filters may reflect the previous view. <button className="underline" onClick={() => void load()}>Retry saved-data read</button></p>}

        {state.kind === "loading" && <LoadingState />}

        {state.kind === "error" && (
          <div
            role="alert"
            className="bg-red-500/10 border border-red-500/30 text-red-300 text-sm rounded-xl px-4 py-3"
          >
            {state.message}
            <button className="ml-3 underline" onClick={() => void load()}>Retry saved-data read</button>
          </div>
        )}

        {state.kind === "ready" && state.items.length === 0 && (
          <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-8 text-center text-sm text-zinc-500">
            {!hasFilters && <div className="day-empty"><span aria-hidden>⌕</span><Link href="/">Start a new check →</Link></div>}
            {hasFilters ? "No investigations match these filters." : "No saved investigations yet. Run a search and use “Save to Workspace”."}
          </div>
        )}

        {state.kind === "ready" && state.items.length > 0 && (
          <ul className="space-y-2">
            {state.items.map((item) => (
              <InvestigationRow
                key={item.id}
                item={item}
                onDelete={() => handleDelete(item.id)}
              />
            ))}
          </ul>
        )}
      </div>
    </main>
  );
}

function LoadingState() {
  return <LoadingRows label="Loading saved investigations" />;
}

function WorkspaceSummary({ items }: { items: WorkspaceListItem[] }) {
  const high = items.filter((item) => item.severity !== null && item.severity >= 3).length;
  const open = items.filter((item) => item.status === "open" || item.status === "in_progress").length;
  return <div className="grid grid-cols-2 gap-2 sm:grid-cols-4"><SummaryCard label="Visible investigations" value={items.length} /><SummaryCard label="Open / active" value={open} /><SummaryCard label="High priority" value={high} /><SummaryCard label="Archived" value={items.filter((item) => item.status === "archived").length} /></div>;
}

function SummaryCard({ label, value }: { label: string; value: number }) {
  return <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 px-3 py-2.5"><p className="text-[11px] text-zinc-500">{label}</p><p className="mt-1 text-xl font-semibold text-zinc-100">{value}</p></div>;
}

function InvestigationRow({
  item,
  onDelete,
}: {
  item: WorkspaceListItem;
  onDelete: () => void;
}) {
  return (
    <li data-ui-row className="bg-zinc-900 border border-zinc-800 rounded-2xl p-4 flex items-center gap-3">
      <Link href={`/workspace/${item.id}`} className="flex-1 min-w-0 group">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm text-white group-hover:underline truncate">{item.title}</span>
          <StatusBadge status={item.status} />
          {item.severity !== null && (
            <span
              className={`text-[10px] px-2 py-0.5 rounded-full border ${severityClasses(item.severity)}`}
            >
              {severityLabel(item.severity)}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 mt-1 flex-wrap">
          <span className="text-[11px] text-zinc-500">{entityLabel(item.investigation_type)}</span>
          <span className="text-zinc-700">·</span>
          <span className="text-[11px] text-zinc-600">
            Updated {new Date(item.updated_at).toLocaleDateString()}
          </span>
          {item.tags.length > 0 && (
            <>
              <span className="text-zinc-700">·</span>
              {item.tags.slice(0, 4).map((tag) => (
                <span
                  key={tag}
                  className="text-[10px] text-zinc-400 bg-zinc-800 rounded-full px-2 py-0.5"
                >
                  {tag}
                </span>
              ))}
            </>
          )}
        </div>
      </Link>
      <WorkPreview kind="investigation" item={item} />
      <button
        onClick={onDelete}
        aria-label={`Delete ${item.title}`}
        className="shrink-0 text-xs text-zinc-500 hover:text-red-400 transition-colors px-2 py-1"
      >
        Delete
      </button>
    </li>
  );
}

function StatusBadge({ status }: { status: WorkspaceStatus }) {
  const labels: Record<WorkspaceStatus, string> = {
    open: "Open",
    in_progress: "In Progress",
    closed: "Closed",
    archived: "Archived",
  };
  const classes: Record<WorkspaceStatus, string> = {
    open: "text-blue-400 bg-blue-500/10 border-blue-500/30",
    in_progress: "text-amber-400 bg-amber-500/10 border-amber-500/30",
    closed: "text-emerald-400 bg-emerald-500/10 border-emerald-500/30",
    archived: "text-zinc-400 bg-zinc-700/20 border-zinc-600/40",
  };
  return (
    <span className={`text-[10px] px-2 py-0.5 rounded-full border ${classes[status]}`}>
      {labels[status]}
    </span>
  );
}
