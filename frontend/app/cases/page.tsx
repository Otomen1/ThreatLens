"use client";
import { WorkPreview } from "@/components/experience/WorkPreview";
import { WorkHeader, WorkFilters } from "@/components/experience/WorkHeader";
import { FilterSummary } from "@/components/ui/FilterSummary";
import { useListFilters } from "@/hooks/useListFilters";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import { LoadingRows } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/ToastProvider";
import {
  createCase,
  listCases,
  type Case,
  type CasePriority,
  type CaseStatus,
} from "@/lib/api";

type State =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; items: Case[] };

const STATUS_OPTIONS: { value: CaseStatus | ""; label: string }[] = [
  { value: "", label: "All statuses" },
  { value: "open", label: "Open" },
  { value: "in_progress", label: "In Progress" },
  { value: "resolved", label: "Resolved" },
  { value: "closed", label: "Closed" },
];

const PRIORITY_OPTIONS: { value: CasePriority | ""; label: string }[] = [
  { value: "", label: "All priorities" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];

const FILTERS = { title: [], status: STATUS_OPTIONS.map((item) => item.value), priority: PRIORITY_OPTIONS.map((item) => item.value), owner: [], tag: [] };

export default function CasesPage() {
  const { notify } = useToast();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [updating, setUpdating] = useState(false);
  const [readError, setReadError] = useState("");
  const { filters: { title, status, priority, owner, tag }, update, hydrated } = useListFilters(FILTERS);
  const setTitle = (value: string) => update("title", value);
  const setStatus = (value: string) => update("status", value);
  const setPriority = (value: string) => update("priority", value);
  const setOwner = (value: string) => update("owner", value);
  const setTag = (value: string) => update("tag", value);
  const [creating, setCreating] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setUpdating(true); setReadError("");
    setState((previous) => previous.kind === "ready" ? previous : { kind: "loading" });
    try {
      const res = await listCases(
        {
          title: title.trim() || undefined,
          status: (status as CaseStatus) || undefined,
          priority: (priority as CasePriority) || undefined,
          owner: owner.trim() || undefined,
          tag: tag.trim() || undefined,
        },
        controller.signal,
      );
      if (!controller.signal.aborted) setState({ kind: "ready", items: res.cases });
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (controller.signal.aborted) return;
      const message = err instanceof Error ? err.message : "Could not reach the service.";
      setReadError(message);
      setState((previous) => previous.kind === "ready" ? previous : { kind: "error", message });
    } finally {
      if (!controller.signal.aborted) setUpdating(false);
    }
  }, [title, status, priority, owner, tag]);

  useEffect(() => {
    if (hydrated) void load();
    return () => abortRef.current?.abort();
  }, [load, hydrated]);

  return (
    <main data-list-ready={hydrated && state.kind === "ready" && !updating} className="min-h-screen px-4 py-10 sm:py-14">
      <div className="w-full max-w-4xl mx-auto space-y-6">
        <WorkHeader>
          <Link href="/" className="text-xs text-zinc-500 hover:text-zinc-300 transition-colors">
            ← Back to Search
          </Link>
          <h1 className="text-2xl font-semibold text-white tracking-tight mt-1">
            Case Management
          </h1>
          <p className="text-zinc-500 text-sm mt-1">
            Operational cases that organize saved Workspace investigations by reference. A case
            never duplicates an investigation&apos;s content.
          </p>
        </WorkHeader>

        <NewCaseForm
          creating={creating}
          onCreate={async (request) => {
            setCreating(true);
            try {
              await createCase(request);
              await load();
              localStorage.removeItem("threatlens:navigation-summary:v1");
              window.dispatchEvent(new Event("threatlens:navigation-summary-invalidated"));
              notify("Case created.");
            } catch (error) {
              notify("Case could not be created.", "error");
              throw error;
            } finally {
              setCreating(false);
            }
          }}
        />

        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && load()}
            placeholder="Search title…"
            aria-label="Search case titles"
            className="flex-1 min-w-[160px] bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-white placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
          />
          <WorkFilters>
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value as CaseStatus | "")}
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
              value={priority}
              onChange={(e) => setPriority(e.target.value as CasePriority | "")}
              aria-label="Filter by priority"
              className="bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-zinc-300 focus:outline-none focus:border-zinc-600"
            >
              {PRIORITY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <input
              type="text"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && load()}
              placeholder="Owner…"
              aria-label="Filter by owner"
              className="w-32 bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-white placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
            />
            <input
              type="text"
              value={tag}
              onChange={(e) => setTag(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && load()}
              placeholder="Tag…"
              aria-label="Filter by tag"
              className="w-28 bg-zinc-900 border border-zinc-800 rounded-xl px-3 py-2 text-sm text-white placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
            />
          </WorkFilters>
        </div>

        <FilterSummary filters={[
          ...(title.trim() ? [{ key: "title", label: "Search", value: title, remove: () => setTitle("") }] : []),
          ...(status ? [{ key: "status", label: "Status", value: status, remove: () => setStatus("") }] : []),
          ...(priority ? [{ key: "priority", label: "Priority", value: priority, remove: () => setPriority("") }] : []),
          ...(owner.trim() ? [{ key: "owner", label: "Owner", value: owner, remove: () => setOwner("") }] : []),
          ...(tag.trim() ? [{ key: "tag", label: "Tag", value: tag, remove: () => setTag("") }] : []),
        ]} reset={() => { setTitle(""); setStatus(""); setPriority(""); setOwner(""); setTag(""); }} />
        {updating && state.kind === "ready" && <p role="status" className="text-xs text-zinc-500">Updating cases… Previous rows remain visible.</p>}
        {readError && state.kind === "ready" && <p role="alert" className="text-sm text-amber-200">{readError} Previous rows retained; filters may reflect the previous view. <button className="underline" onClick={() => void load()}>Retry saved-data read</button></p>}
        {state.kind === "loading" && <LoadingRows label="Loading cases" />}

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
            <span className="day-empty" aria-hidden>＋</span>
            No cases yet. Create one above to group notes and saved investigations.
          </div>
        )}

        {state.kind === "ready" && state.items.length > 0 && (
          <ul className="space-y-2">
            {state.items.map((item) => (
              <CaseRow key={item.id} item={item} />
            ))}
          </ul>
        )}
      </div>
    </main>
  );
}

function NewCaseForm({
  creating,
  onCreate,
}: {
  creating: boolean;
  onCreate: (request: { title: string; priority: CasePriority; owner?: string }) => Promise<void>;
}) {
  const [open, setOpen] = useState(() => typeof window !== "undefined" && new URLSearchParams(window.location.search).get("focus") === "create");
  const [title, setTitle] = useState("");
  const [priority, setPriority] = useState<CasePriority>("medium");
  const [owner, setOwner] = useState("");

  async function submit() {
    if (!title.trim()) return;
    try {
      await onCreate({ title: title.trim(), priority, owner: owner.trim() || undefined });
      setTitle("");
      setOwner("");
      setPriority("medium");
      setOpen(false);
    } catch { /* The parent keeps the form open and shows a toast. */ }
  }

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="text-xs font-medium text-zinc-300 hover:text-white bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 rounded-xl px-4 py-2 transition-colors"
      >
        + New Case
      </button>
    );
  }

  return (
    <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-4 space-y-3">
      <input
        data-focus="create"
        type="text"
        value={title}
        onChange={(e) => setTitle(e.target.value)}
        placeholder="Case title"
        aria-label="New case title"
        autoFocus
        className="w-full bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-sm text-white placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
      />
      <div className="flex flex-wrap gap-2">
        <select
          value={priority}
          onChange={(e) => setPriority(e.target.value as CasePriority)}
          aria-label="New case priority"
          className="bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-sm text-zinc-300 focus:outline-none"
        >
          <option value="low">Low</option>
          <option value="medium">Medium</option>
          <option value="high">High</option>
          <option value="critical">Critical</option>
        </select>
        <input
          type="text"
          value={owner}
          onChange={(e) => setOwner(e.target.value)}
          placeholder="Owner (optional)"
          aria-label="New case owner"
          className="flex-1 min-w-[140px] bg-zinc-950 border border-zinc-800 rounded-lg px-3 py-2 text-sm text-white placeholder-zinc-600 focus:outline-none focus:border-zinc-600"
        />
      </div>
      <div className="flex items-center gap-2">
        <button
          onClick={submit}
          disabled={creating || !title.trim()}
          className="text-xs font-medium text-white bg-zinc-700 hover:bg-zinc-600 disabled:opacity-40 disabled:cursor-not-allowed rounded-lg px-3 py-1.5 transition-colors"
        >
          {creating ? "Creating…" : "Create"}
        </button>
        <button
          onClick={() => setOpen(false)}
          className="text-xs text-zinc-500 hover:text-zinc-300 transition-colors"
        >
          Cancel
        </button>
      </div>
    </div>
  );
}

function CaseRow({ item }: { item: Case }) {
  return (
    <li data-ui-row className="bg-zinc-900 border border-zinc-800 rounded-2xl p-4">
      <Link href={`/cases/${item.id}`} className="block group">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm text-white group-hover:underline truncate">{item.title}</span>
          <StatusBadge status={item.status} />
          <PriorityBadge priority={item.priority} />
        </div>
        <div className="flex items-center gap-2 mt-1 flex-wrap">
          {item.owner && <span className="text-[11px] text-zinc-500">{item.owner}</span>}
          {item.owner && <span className="text-zinc-700">·</span>}
          <span className="text-[11px] text-zinc-600">
            Updated {new Date(item.updated_at).toLocaleDateString()}
          </span>
          <span className="text-zinc-700">·</span>
          <span className="text-[11px] text-zinc-600">
            {item.linked_workspace_ids.length} linked
          </span>
          <span className="text-zinc-700">·</span>
          <span className="text-[11px] text-zinc-600">{item.notes.length} notes</span>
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
      <WorkPreview kind="case" item={item} />
    </li>
  );
}

function StatusBadge({ status }: { status: CaseStatus }) {
  const labels: Record<CaseStatus, string> = {
    open: "Open",
    in_progress: "In Progress",
    resolved: "Resolved",
    closed: "Closed",
  };
  const classes: Record<CaseStatus, string> = {
    open: "text-blue-400 bg-blue-500/10 border-blue-500/30",
    in_progress: "text-amber-400 bg-amber-500/10 border-amber-500/30",
    resolved: "text-emerald-400 bg-emerald-500/10 border-emerald-500/30",
    closed: "text-zinc-400 bg-zinc-700/20 border-zinc-600/40",
  };
  return (
    <span className={`text-[10px] px-2 py-0.5 rounded-full border ${classes[status]}`}>
      {labels[status]}
    </span>
  );
}

function PriorityBadge({ priority }: { priority: CasePriority }) {
  const labels: Record<CasePriority, string> = {
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical",
  };
  const classes: Record<CasePriority, string> = {
    low: "text-zinc-400 bg-zinc-700/20 border-zinc-600/40",
    medium: "text-blue-400 bg-blue-500/10 border-blue-500/30",
    high: "text-orange-400 bg-orange-500/10 border-orange-500/30",
    critical: "text-red-400 bg-red-500/10 border-red-500/30",
  };
  return (
    <span className={`text-[10px] px-2 py-0.5 rounded-full border ${classes[priority]}`}>
      {labels[priority]}
    </span>
  );
}
