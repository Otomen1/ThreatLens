"use client";

import { useMobileDaybreak } from "@/components/Appearance";
import { SheetGrip } from "@/components/ui/PhoneGestures";
import { VersionCompare } from "./VersionCompare";
import "./review.css";
import { useAppearance } from "@/components/Appearance";
import { WorkHeader, WorkFilters } from "@/components/experience/WorkHeader";
import Link from "next/link";
import { FilterSummary, type ActiveFilter } from "@/components/ui/FilterSummary";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { getInvestigation, listInvestigations, testDetection, updateInvestigation, type DetectionArtifact, type DetectionReviewStatus, type WorkspaceInvestigation } from "@/lib/api";
import { LoadingRows } from "@/components/ui/Skeleton";
import { CopyButton } from "@/components/ui/CopyButton";
import { useToast } from "@/components/ui/ToastProvider";
import { RecoveryPanel } from "@/components/ui/RecoveryPanel";
import { detectionLanguageLabel, detectionSeverityClass, detectionSeverityLabel, artifactFilename } from "@/lib/detection";
import { readDetectionVersions, versionHistoryExportName, withDetectionVersion } from "@/lib/detectionVersioning";
import { readPreferences, useExperiencePreferences, writePreferences } from "@/lib/experiencePreferences";

type Rule = DetectionArtifact & { investigationId: string; investigationTitle: string };
type RuleGroup = { key: string; title: string; investigationId: string; investigationTitle: string; rules: Rule[] };

export default function DetectionsPage() {
  const day = useAppearance() === "daybreak";
  const { notify } = useToast();
  const preferences = useExperiencePreferences();
  const [sort, setSort] = useState("name");
  const [view, setView] = useState("compact");
  const [origin, setOrigin] = useState("");
  const [hydrated, setHydrated] = useState(false);
  const [records, setRecords] = useState<WorkspaceInvestigation[]>([]);
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [language, setLanguage] = useState("all");
  const [formatsOverride, setFormatsOverride] = useState(false);
  const [severity, setSeverity] = useState("all");
  const [iocType, setIocType] = useState("all");
  const [reviewStatus, setReviewStatus] = useState("all");
  const [validationLevel, setValidationLevel] = useState("all");
  const [mappingProfile, setMappingProfile] = useState("all");
  const [qualityBand, setQualityBand] = useState("all");
  const [freshness, setFreshness] = useState("all");
  const [retry, reload] = useState(0);
  const [notice, setNotice] = useState("");
  const [expandAll, setExpandAll] = useState(false);
  const [expandSignal, setExpandSignal] = useState(0);
  useEffect(() => { setExpandAll(view === "card"); setExpandSignal((s) => s + 1); }, [view]);
  const [query, setQuery] = useState("");
  const [showExcluded, setShowExcluded] = useState(false);
  const [selectedGroups, setSelectedGroups] = useState<Set<string>>(new Set());
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const lastFilters = useRef<string | null>(null);
  useEffect(() => {
    const load = () => {
      const defaults = readPreferences();
      const p = new URLSearchParams(window.location.search);
      setSort(p.get("sort") === "severity" ? "severity" : "name");
      setOrigin(p.get("investigation") ?? ""); setLanguage(p.get("language") ?? "all"); setFormatsOverride(p.has("language"));
      setQuery(p.get("q") ?? ""); setView(p.get("view") === "card" ? "card" : p.has("view") ? "compact" : defaults.view);
      const size = Number(p.get("page_size")); setPageSize([10, 20, 50].includes(size) ? size : defaults.pageSize);
      setPage(Math.max(1, Math.min(10000, Number(p.get("page")) || 1)));
      setSeverity(p.get("severity") ?? "all"); setIocType(p.get("ioc_type") ?? "all");
      setReviewStatus(p.get("review") ?? "all"); setValidationLevel(p.get("validation") ?? "all");
      setMappingProfile(p.get("mapping") ?? "all"); setQualityBand(p.get("quality") ?? "all");
      setFreshness(p.get("freshness") ?? "all"); setShowExcluded(p.get("excluded") === "true");
      lastFilters.current = JSON.stringify([p.get("language") ?? "all", p.get("severity") ?? "all", p.get("ioc_type") ?? "all", p.get("review") ?? "all", p.get("validation") ?? "all", p.get("mapping") ?? "all", p.get("quality") ?? "all", p.get("freshness") ?? "all", p.get("q") ?? "", [10, 20, 50].includes(size) ? size : defaults.pageSize, p.get("excluded") === "true"]);
      setHydrated(true);
    };
    load(); window.addEventListener("popstate", load);
    return () => window.removeEventListener("popstate", load);
  }, []);
  useEffect(() => {
    if (!hydrated) return;
    const p = new URLSearchParams(window.location.search);
    language === "all" && !formatsOverride ? p.delete("language") : p.set("language", language);
    query ? p.set("q", query) : p.delete("q"); p.set("view", view); p.set("page_size", String(pageSize));
    for (const [key, value] of [["severity", severity], ["ioc_type", iocType], ["review", reviewStatus], ["validation", validationLevel], ["mapping", mappingProfile], ["quality", qualityBand], ["freshness", freshness]]) value === "all" ? p.delete(key) : p.set(key, value);
    showExcluded ? p.set("excluded", "true") : p.delete("excluded");
    sort === "name" ? p.delete("sort") : p.set("sort", sort);
    page === 1 ? p.delete("page") : p.set("page", String(page));
    window.history.replaceState(window.history.state, "", `/detections?${p}`);
  }, [sort, language, formatsOverride, query, view, pageSize, page, hydrated, severity, iocType, reviewStatus, validationLevel, mappingProfile, qualityBand, freshness, showExcluded]);

  useEffect(() => {
    if (!hydrated) return;
    const controller = new AbortController();
    (async () => {
      try {
        const listed = await listInvestigations({}, controller.signal);
        const loaded: WorkspaceInvestigation[] = [];
        const items = listed.investigations.filter(item => item.has_detections !== false && (!origin || item.id === origin));
        for (let i = 0; i < items.length; i += 4) {
          if (controller.signal.aborted) return;
          loaded.push(...await Promise.all(items.slice(i,i+4).map(item => getInvestigation(item.id, controller.signal))));
        }
        if (controller.signal.aborted) return;
        setRecords(loaded);
        setState("ready");
      } catch (error) {
        if (!(error instanceof DOMException && error.name === "AbortError")) setState("error");
      }
    })();
    return () => controller.abort();
  }, [retry, origin, hydrated]);

  const scoped = useMemo(() => records.flatMap((record) =>
    (record.detection_package?.artifacts ?? []).map((artifact) => ({
      ...artifact, investigationId: record.id, investigationTitle: record.title,
    })),
  ).filter((rule) => !origin || rule.investigationId === origin)
    .filter((rule) => language === "all" ? formatsOverride || !preferences.formats.length || preferences.formats.includes(rule.language) : rule.language === language)
    .filter((rule) => severity === "all" || rule.severity === Number(severity))
    .filter((rule) => iocType === "all" || getIocType(rule.title) === iocType)
    .filter((rule) => validationLevel === "all" || (rule.validation.level ?? "structural") === validationLevel)
    .filter((rule) => mappingProfile === "all" || (rule.metadata?.mapping_profile ?? "generic") === mappingProfile)
    .filter((rule) => qualityBand === "all" || (rule.quality?.band ?? "not_recorded") === qualityBand)
    .filter((rule) => freshness === "all" || (rule.freshness?.status ?? "unknown") === freshness)
    .filter((rule) => showExcluded || rule.metadata?.excluded !== "true")
    .filter((rule) => `${rule.title} ${rule.description} ${rule.content}`.toLowerCase().includes(query.toLowerCase().trim())), [records, language, formatsOverride, severity, iocType, validationLevel, mappingProfile, qualityBand, freshness, showExcluded, query, origin, preferences.formats]);
  const rules = useMemo(() => scoped.filter(rule => reviewStatus === "all" || rule.review_status === reviewStatus), [scoped, reviewStatus]);
  const groups = useMemo<RuleGroup[]>(() => {
    const grouped = new Map<string, RuleGroup>();
    for (const rule of rules) {
      const key = `${rule.investigationId}:${rule.title}`;
      const existing = grouped.get(key);
      if (existing) existing.rules.push(rule);
      else grouped.set(key, { key, title: rule.title, investigationId: rule.investigationId, investigationTitle: rule.investigationTitle, rules: [rule] });
    }
    const highest = (group: RuleGroup) => Math.max(...group.rules.map(rule => rule.severity));
    return [...grouped.values()].sort((a, b) =>
      (sort === "severity" ? highest(b) - highest(a) : 0) || a.title.localeCompare(b.title));
  }, [rules, sort]);
  const languages = [...new Set(records.flatMap(r => r.detection_package?.artifacts.map(rule => rule.language) ?? []))];
  const mappings = [...new Set(records.flatMap((record) => (record.detection_package?.artifacts ?? []).map((artifact) => artifact.metadata?.mapping_profile ?? "generic")))];
  const pageCount = Math.max(1, Math.ceil(groups.length / pageSize));
  const visibleGroups = groups.slice((page - 1) * pageSize, page * pageSize);
  const filterOptions: [string, string, string, (value: string) => void][] = [
    ["language", "Language", language, (value) => { setLanguage(value); setFormatsOverride(true); }],
    ["severity", "Severity", severity, setSeverity], ["ioc_type", "IOC type", iocType, setIocType],
    ["review", "Review", reviewStatus, setReviewStatus], ["validation", "Validation", validationLevel, setValidationLevel],
    ["mapping", "Mapping", mappingProfile, setMappingProfile], ["quality", "Quality", qualityBand, setQualityBand],
    ["freshness", "Freshness", freshness, setFreshness],
  ];
  const activeFilters: ActiveFilter[] = filterOptions.filter(([, , value]) => value !== "all").map(([key, label, value, setter]) => ({ key, label, value, remove: () => setter("all") }));
  if (query.trim()) activeFilters.push({ key: "query", label: "Search", value: query, remove: () => setQuery("") });
  if (showExcluded) activeFilters.push({ key: "excluded", label: "Excluded", value: "Included", remove: () => setShowExcluded(false) });
  const filterKey = JSON.stringify([language, severity, iocType, reviewStatus, validationLevel, mappingProfile, qualityBand, freshness, query, pageSize, showExcluded]);
  useEffect(() => { if (hydrated && lastFilters.current !== filterKey) { lastFilters.current = filterKey; setPage(1); } }, [filterKey, hydrated]);
  useEffect(() => { if (state === "ready" && hydrated && page > pageCount) setPage(pageCount); }, [state, hydrated, page, pageCount]);

  const filters = <>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Filter by severity" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All severities</option>{[4, 3, 2, 1, 0].map((item) => <option key={item} value={item}>{detectionSeverityLabel(item)}</option>)}</select>
          <select value={iocType} onChange={(e) => setIocType(e.target.value)} aria-label="Filter by IOC type" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All IOC types</option><option value="domain">Domains</option><option value="ip">IP addresses</option><option value="url">URLs</option><option value="hash">File hashes</option></select>
          <select value={reviewStatus} onChange={(e) => setReviewStatus(e.target.value)} aria-label="Filter by review status" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All review statuses</option><option value="draft">Draft</option><option value="reviewed">Reviewed</option><option value="approved">Approved</option><option value="rejected">Rejected</option></select>
          <select value={validationLevel} onChange={(e) => setValidationLevel(e.target.value)} aria-label="Filter by validation level" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All validation</option><option value="structural">Structural</option><option value="compiled">Compiled</option><option value="fixture_tested">Fixture tested</option><option value="unavailable">Structural only</option></select>
          <select value={mappingProfile} onChange={(e) => setMappingProfile(e.target.value)} aria-label="Filter by field mapping" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All mappings</option>{mappings.map((item) => <option key={item} value={item}>{item}</option>)}</select>
          <select value={qualityBand} onChange={(e) => setQualityBand(e.target.value)} aria-label="Filter by rule quality" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All quality</option><option value="strong">Strong</option><option value="review">Review</option><option value="weak">Weak</option><option value="do_not_deploy">Do not deploy</option></select>
          <select value={freshness} onChange={(e) => setFreshness(e.target.value)} aria-label="Filter by evidence freshness" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value="all">All freshness</option><option value="fresh">Fresh</option><option value="review_due">Review due</option><option value="expired">Expired</option><option value="unknown">Unknown age</option></select>
  </>;
  const advancedFilters = day ? (
    <details className="day-rule-filters">
      <summary>More filters</summary>
      <div>{filters}</div>
    </details>
  ) : filters;

  function exportRules() {
    notify("Filtered rules exported.");
    const payload = rules.map(({ investigationId, investigationTitle, ...rule }) => ({ investigationId, investigationTitle, ...rule }));
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = "threatlens-detections.json"; link.click(); URL.revokeObjectURL(link.href);
  }
  function selectedSigma() {
    const selected = groups.filter((group) => selectedGroups.has(group.key));
    const types = new Set(selected.map((group) => getIocType(group.title)));
    if (selected.length < 2 || types.size !== 1) { setNotice("Select at least two IOCs of the same type."); return null; }
    const type = [...types][0]; const values = selected.map((group) => group.title.split(":").slice(1).join(":").trim()).filter(Boolean).sort();
    const field = type === "domain" ? "query" : type === "ip" ? "dst_ip" : type === "url" ? "c-uri|contains" : "Hashes|contains";
    if (type === "other" || new Set(values).size !== values.length || values.length !== selected.length) { setNotice("Choose distinct indicators of one supported type."); return null; }
    const category = type === "domain" ? "dns" : type === "ip" ? "network" : type === "url" ? "http" : "file";
    const content = [`title: ThreatLens selected IOC match`, `status: experimental`, `logsource:`, `  category: ${type === "domain" ? "dns" : type === "ip" ? "firewall" : type === "url" ? "proxy" : "process_creation"}`, `detection:`, `  selection:`, `    ${field}: [${values.map((value) => JSON.stringify(value)).join(", ")}]`, `  condition: selection`, ``].join("\n");
    return { selected, type, values, category, content };
  }
  function exportSelectedSigma() {
    const combined = selectedSigma();
    if (!combined) return;
    const { content } = combined;
    const blob = new Blob([content], { type: "text/yaml" }); const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = "threatlens-selected-iocs.yml"; link.click(); URL.revokeObjectURL(link.href);
  }
  async function saveSelectedSigma() {
    const combined = selectedSigma();
    if (!combined) return;
    const { selected, type, values, category, content } = combined;
    const record = await getInvestigation(selected[0].investigationId); if (!record.detection_package) throw new Error("Package missing");
    const id = `det_combined_${hashText(`${type}|${values.join("|")}`)}`;
    const artifact = { id, language: "sigma", target: { language: "sigma", platform: "generic" }, title: `Combined ${type} IOC match (${values.length})`, description: `Analyst-composed Sigma rule for ${values.length} selected ${type} indicators.`, content, severity: Math.max(...selected.flatMap((group) => group.rules.map((rule) => rule.severity))), category, capabilities: ["ioc_match"], source_finding_ids: selected.flatMap((group) => group.rules.flatMap((rule) => rule.source_finding_ids)), references: [], validation: { status: "unvalidated", validator: null, messages: [] }, review_status: "draft", review_note: "Analyst-composed draft; verify against the target schema.", reviewed_at: null, reviewed_by: null, rule_id: id, metadata: { generator: "analyst-composer", combined: "true", version: "1", source_iocs: values.join(",") } } as unknown as DetectionArtifact;
    const previous = record.detection_package.artifacts.find((item) => item.id === id);
    if (previous) { setNotice("This combination already exists. The saved rule was left unchanged."); return; }
    const pkg = { ...record.detection_package, languages: [...new Set([...record.detection_package.languages, artifact.language])], artifacts: [...record.detection_package.artifacts, artifact] };
    const updated = await updateInvestigation(record.id, { detection_package: pkg });
    setRecords((items) => items.map((item) => item.id === updated.id ? updated : item)); setSelectedGroups(new Set()); setNotice("Combined Sigma rule saved as a draft for review.");
  }

  return (
    <main data-list-ready={hydrated && state === "ready"} className="detection-list min-h-screen px-4 py-10 sm:py-14">
      <div className="mx-auto w-full max-w-6xl space-y-6">
        <WorkHeader>
          <Link href="/workspace" className="text-xs text-zinc-500 hover:text-zinc-300">← Investigation Workspace</Link>
          <h1 className="mt-2 text-2xl font-semibold tracking-tight">Detection Workspace</h1>
          <p className="mt-1 text-sm text-zinc-500">Generated rules from saved investigations, organized for review and export.</p>
        </WorkHeader>
        {day && state === "ready" && <div className="review-stats">
          <span><b>{scoped.length}</b>Rules</span>
          <span><b>{scoped.filter(r => r.review_status === "draft").length}</b>To review</span>
          <span><b>{scoped.filter(r => r.review_status === "approved").length}</b>Approved</span>
        </div>}
        <div className="flex flex-wrap gap-2">
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search rules…" aria-label="Search detection rules" className="min-w-[220px] flex-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm outline-none focus:border-zinc-600" />
          <WorkFilters>
            <select value={language} onChange={(e) => { setLanguage(e.target.value); setFormatsOverride(true); }} aria-label="Filter by detection language" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none">
              <option value="all">All languages</option>{languages.map((item) => <option key={item} value={item}>{detectionLanguageLabel(item)}</option>)}
            </select>
            {advancedFilters}
            <select value={pageSize} onChange={(e) => { const size = Number(e.target.value); setPageSize(size); writePreferences({ pageSize: size }); }} aria-label="Rules per page" className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-300 outline-none"><option value={10}>10 per page</option><option value={20}>20 per page</option><option value={50}>50 per page</option></select>
            <select aria-label="Sort indicators" className="rounded-xl border border-zinc-800 bg-zinc-900 p-2" value={sort} onChange={e => { setSort(e.target.value); setPage(1); }}>
              <option value="name">Name A–Z</option><option value="severity">Highest severity</option>
            </select>
            <select aria-label="Rule view" value={view} onChange={(e) => { setView(e.target.value); writePreferences({ view: e.target.value as "compact" | "card" }); }} className="rounded-xl border border-zinc-800 bg-zinc-900 p-2"><option value="compact">Compact</option><option value="card">Cards</option></select>
            <label className="flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-sm text-zinc-400"><input type="checkbox" checked={showExcluded} onChange={(e) => setShowExcluded(e.target.checked)} /> Show excluded</label>
          </WorkFilters>
        </div>
        {day && <div className="review-tabs" role="group" aria-label="Quick review filters">
          {["all","draft","approved"].map((item,i) => <button key={item} aria-pressed={reviewStatus === item}
            onClick={() => setReviewStatus(item)}>{["All","To review","Approved"][i]}</button>)}
        </div>}
        <FilterSummary filters={activeFilters} reset={() => { for (const [, , , setter] of filterOptions) setter("all"); setQuery(""); setShowExcluded(false); setPage(1); }} />
        {state === "loading" && <LoadingRows rows={4} label="Loading generated detections" />}
        {state === "error" && <Panel>Could not load saved detections. <button className="underline" onClick={() => { setState("loading"); reload(v => v+1); }}>Retry</button></Panel>}
        {state === "ready" && rules.length === 0 && <Panel>No generated detections match this view. Generate detections from an investigation, then save it to the Workspace.</Panel>}
        {state === "ready" && groups.length > 0 && <div className="ui-action-toolbar"><p className="text-xs text-zinc-500">{groups.length} IOC{groups.length === 1 ? "" : "s"} · {rules.length} generated rule{rules.length === 1 ? "" : "s"} · {rules.filter((rule) => rule.review_status === "approved").length} approved</p><div className="ui-toolbar-actions"><button type="button" onClick={exportRules} className="rounded-lg border border-sky-500/30 px-3 py-1.5 text-xs text-sky-300 hover:bg-sky-500/10">Export filtered JSON</button>{selectedGroups.size > 1 && <><button type="button" onClick={exportSelectedSigma} className="rounded-lg border border-indigo-500/30 px-3 py-1.5 text-xs text-indigo-300 hover:bg-indigo-500/10">Export selected Sigma</button><button type="button" onClick={() => void saveSelectedSigma().catch(() => setNotice("Save could not be confirmed. Check Workspace before retrying."))} className="rounded-lg border border-emerald-500/30 px-3 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/10">Save combined draft</button></>}<button type="button" onClick={() => { setExpandAll(true); setExpandSignal((value) => value + 1); }} className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 hover:bg-zinc-900">Expand all</button><button type="button" onClick={() => { setExpandAll(false); setExpandSignal((value) => value + 1); }} className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 hover:bg-zinc-900">Collapse all</button></div></div>}
        {records.some((record) => (record.detection_package?.generation_issues?.length ?? 0) > 0) && <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200" role="status">Some detection formats failed to generate. Expand the source investigation for details.</div>}
        {notice && <div className="flex items-center justify-between rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-sm text-sky-200" role="status"><span>{notice}</span><button type="button" onClick={() => setNotice("")} className="rounded px-2 py-1 text-xs hover:bg-sky-500/10">Dismiss</button></div>}
        <div className="grid gap-3">
          {visibleGroups.map((group) => <IocGroup key={group.key} group={group} selected={selectedGroups.has(group.key)} onSelect={(checked) => setSelectedGroups((current) => { const next = new Set(current); checked ? next.add(group.key) : next.delete(group.key); return next; })} expandAll={expandAll} expandSignal={expandSignal} onUpdated={(record) => setRecords((items) => items.map((item) => item.id === record.id ? record : item))} />)}
        </div>
        {state === "ready" && pageCount > 1 && <div className="flex items-center justify-between border-t border-zinc-800 pt-4"><button type="button" disabled={page === 1} onClick={() => setPage((value) => value - 1)} className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 disabled:opacity-40">Previous</button><span className="text-xs text-zinc-500">Page {page} of {pageCount}</span><button type="button" disabled={page === pageCount} onClick={() => setPage((value) => value + 1)} className="rounded-lg border border-zinc-800 px-3 py-1.5 text-xs text-zinc-400 disabled:opacity-40">Next</button></div>}
      </div>
    </main>
  );
}

function Panel({ children }: { children: ReactNode }) {
  return <div className="rounded-2xl border border-zinc-800 bg-zinc-900 p-8 text-center text-sm text-zinc-500">{children}</div>;
}

function getIocType(title: string): string {
  const value = title.split(":", 1)[0].toLowerCase();
  if (value.includes("domain")) return "domain";
  if (value.includes("ip address")) return "ip";
  if (value.includes("url")) return "url";
  if (value.includes("hash")) return "hash";
  return "other";
}

function hashText(value: string): string {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) hash = Math.imul(hash ^ value.charCodeAt(index), 16777619);
  return (hash >>> 0).toString(16).padStart(8, "0");
}

function IocGroup({ group, selected, onSelect, expandAll, expandSignal, onUpdated }: { group: RuleGroup; selected: boolean; onSelect: (checked: boolean) => void; expandAll: boolean; expandSignal: number; onUpdated: (record: WorkspaceInvestigation) => void }) {
  const day = useAppearance() === "daybreak";
  const [open, setOpen] = useState(group.rules.length === 1);
  const [chosen, choose] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const checked = group.rules.filter(rule => chosen.includes(rule.id));
  const pending = checked.filter(rule => rule.review_status === "draft" && rule.validation.status !== "invalid" && rule.metadata?.excluded !== "true");
  async function reviewSelected() {
    setBusy(true); setMessage("");
    try {
      const record = await getInvestigation(group.investigationId);
      const pkg = record.detection_package;
      if (!pkg) throw new Error();
      const artifacts = pkg.artifacts.slice();
      for (const rule of pending) {
        const i = artifacts.findIndex(item => item.id === rule.id);
        const item = artifacts[i];
        if (!item || item.review_status !== "draft" || item.content !== rule.content ||
          item.metadata?.excluded === "true" || item.validation.status === "invalid") throw new Error();
        artifacts[i] = withDetectionVersion(item, { ...item, review_status:"reviewed", reviewed_by:"local-analyst", reviewed_at:new Date().toISOString() });
      }
      onUpdated(await updateInvestigation(record.id,{ detection_package:{ ...pkg, artifacts } }));
      window.dispatchEvent(new Event("threatlens:navigation-summary-invalidated"));
      choose([]); setMessage("Marked " + pending.length + " reviewed.");
    } catch { setMessage("Could not confirm the changes. Reload to check the saved rules."); }
    finally { setBusy(false); }
  }
  function exportChecked() {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(checked,null,2)],{type:"application/json"}));
    link.download = "selected-rules.json"; link.click(); URL.revokeObjectURL(link.href);
  }
  useEffect(() => { if (expandSignal > 0) setOpen(expandAll); }, [expandAll, expandSignal]);
  const languages = [...new Set(group.rules.map((rule) => detectionLanguageLabel(rule.language)))];
  const highest = group.rules.reduce((value, rule) => Math.max(value, Number(rule.severity)), 0);
  const severity = highest;
  return <details data-list-anchor={group.key} className="ioc-review group rounded-2xl border border-zinc-800 bg-zinc-900" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 p-4">
      <input type="checkbox" checked={selected} onChange={(event) => onSelect(event.target.checked)} onClick={(event) => event.stopPropagation()} aria-label={`Select ${group.title} for combined Sigma export`} />
      <span className="flex-1 text-sm font-medium text-white"><span>{group.title}</span>{day && <small className="rule-origin">{group.investigationTitle}</small>}</span>
      <span className="text-xs text-zinc-500">{group.rules.length} format{group.rules.length === 1 ? "" : "s"}</span>
      <span className="hidden text-xs text-zinc-600 sm:inline">{languages.join(" · ")}</span>
      <span className={`rounded border px-2 py-0.5 text-[10px] ${detectionSeverityClass(severity)}`}>{detectionSeverityLabel(severity)}</span>
      <span className="text-zinc-600 group-open:rotate-180">⌄</span>
    </summary>
    <div className="space-y-2 border-t border-zinc-800 p-3">
      <p className="px-1 text-xs text-zinc-500">From <Link className="text-zinc-300 hover:underline" href={`/workspace/${group.investigationId}`}>{group.investigationTitle}</Link></p>
      {group.rules.map(rule => <div key={rule.id} className="review-line">
        {day && <input aria-label={"Select " + detectionLanguageLabel(rule.language) + " rule"} type="checkbox" disabled={busy} checked={chosen.includes(rule.id)}
          onChange={e => choose(e.target.checked ? [...chosen, rule.id] : chosen.filter(id => id !== rule.id))} />}
        <RuleCard rule={rule} onUpdated={onUpdated} />
      </div>)}
      {day && <p className="text-xs text-zinc-500">Offline checks only. No live SIEM testing.</p>}
      {checked.length > 0 && <div className="review-selection">
        <button disabled={busy || !pending.length} onClick={reviewSelected}>Review selected ({pending.length})</button>
        <button onClick={exportChecked}>Export selected ({checked.length})</button>
      </div>}
      {message && <p role="status">{message}</p>}
    </div>
  </details>;
}

function RuleCard({ rule, onUpdated }: { rule: Rule; onUpdated: (record: WorkspaceInvestigation) => void }) {
  const { notify } = useToast();
  const day = useAppearance() === "daybreak";
  const mobile = useMobileDaybreak();
  const noteSheet = useRef<HTMLDialogElement>(null);
  const [section, switchTo] = useState("Overview");
  const locked = rule.review_status === "approved";
  const invalid = rule.validation.status === "invalid";
  const check = rule.validation.status !== "valid" ? rule.validation.status :
    rule.validation.level === "compiled" ? "Compiled" : rule.validation.level === "fixture_tested" ? "Fixture tested" : "Structure checked";
  const [sample, setSample] = useState('{"event_type":"process_start","Image":"powershell.exe"}');
  const [testResult, setTestResult] = useState<string | null>(null);
  const [note, setNote] = useState(rule.review_note ?? "");
  const [noteSaved, setNoteSaved] = useState(false);
  const [actionError, setActionError] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  async function performAction(action: () => Promise<void>) {
    if (actionBusy) return;
    setActionBusy(true); setActionError("");
    try { await action(); }
    catch { setActionError("This change could not be saved. The existing rule and your note are retained; retry manually. Saving a rule does not query intelligence providers."); notify("Rule change could not be saved.", "error"); }
    finally { setActionBusy(false); }
  }
  const versions = readDetectionVersions(rule);
  function downloadVersion(version: number, content: string) {
    const blob = new Blob([content], { type: "text/plain" });
    const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = versionHistoryExportName(rule, version); link.click(); URL.revokeObjectURL(link.href);
  }
  async function review(status: DetectionReviewStatus) {
    const record = await getInvestigation(rule.investigationId);
    const saved = record.detection_package?.artifacts.find(item => item.id === rule.id);
    if (!record.detection_package || !saved || saved.content !== rule.content ||
      saved.review_status !== rule.review_status || saved.review_note !== rule.review_note) throw new Error("Rule changed");
    const pkg = { ...record.detection_package, artifacts: record.detection_package.artifacts.map((item) => item.id === rule.id ? withDetectionVersion(item, { ...item, review_status: status, review_note: note, reviewed_at: new Date().toISOString(), reviewed_by: "local-analyst" }) : item) };
    const updated = await updateInvestigation(record.id, { detection_package: pkg });
    onUpdated(updated);
    localStorage.removeItem("threatlens:navigation-summary:v1");
    window.dispatchEvent(new Event("threatlens:navigation-summary-invalidated"));
    notify(`Detection marked ${status}.`);
  }
  async function saveNote() {
    const record = await getInvestigation(rule.investigationId);
    const saved = record.detection_package?.artifacts.find(item => item.id === rule.id);
    if (!record.detection_package || !saved || saved.content !== rule.content ||
      saved.review_status !== rule.review_status || saved.review_note !== rule.review_note) throw new Error("Rule changed");
    const pkg = { ...record.detection_package, artifacts: record.detection_package.artifacts.map((item) => item.id === rule.id ? withDetectionVersion(item, { ...item, review_note: note }) : item) };
    const updated = await updateInvestigation(record.id, { detection_package: pkg });
    onUpdated(updated); noteSheet.current?.close(); setNoteSaved(true); notify("Analyst note saved."); setTimeout(() => setNoteSaved(false), 1800);
  }
  async function toggleExclusion() {
    const record = await getInvestigation(rule.investigationId);
    const saved = record.detection_package?.artifacts.find(item => item.id === rule.id);
    if (!record.detection_package || !saved || saved.content !== rule.content ||
      saved.review_status !== rule.review_status || saved.review_note !== rule.review_note) throw new Error("Rule changed");
    const excluded = rule.metadata?.excluded === "true";
    const pkg = { ...record.detection_package, artifacts: record.detection_package.artifacts.map((item) => item.id === rule.id ? withDetectionVersion(item, { ...item, metadata: { ...item.metadata, ...(excluded ? { excluded: "false", exclusion_reason: "" } : { excluded: "true", exclusion_reason: "Analyst excluded from detection workspace" }) } }) : item) };
    onUpdated(await updateInvestigation(record.id, { detection_package: pkg }));
  }
  function download() {
    const blob = new Blob([rule.content], { type: "text/plain" });
    const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = artifactFilename(rule); link.click(); URL.revokeObjectURL(link.href);
    notify("Detection rule downloaded.");
  }
  async function runTest() {
    let logs: Record<string, unknown>[];
    try {
      logs = sample.split("\n").filter(line => line.trim()).map(line => JSON.parse(line));
      if (!logs.length || logs.some(log => !log || typeof log !== "object" || Array.isArray(log))) throw new Error();
    } catch { setTestResult("Enter one JSON object per line."); return; }
    try {
      const result = await testDetection(rule.language, rule.content, logs);
      setTestResult(result.messages.join(" ") || `${result.matched_logs}/${result.total_logs} sample log(s) matched.`);
    } catch { setTestResult("Sample test unavailable. Your samples are retained."); }
  }
  return <details className="review-rule group rounded-2xl border border-zinc-800 bg-zinc-900">
    <summary className="flex cursor-pointer list-none flex-wrap items-center gap-2 p-4">
      <span className="flex-1 text-sm font-medium text-white">
        {day && <b>{detectionLanguageLabel(rule.language)}</b>}
        <span className={day ? "rule-origin" : undefined}>{rule.title}</span>
        {day && <small className="rule-origin">{check}</small>}
      </span>
      {day && <span className="review-badge" data-state={rule.review_status}>{rule.review_status === "draft" ? "To review" : rule.review_status}</span>}
      {!day && <span>{detectionLanguageLabel(rule.language)}</span>}
      <span className={`rounded border px-2 py-0.5 text-[10px] ${detectionSeverityClass(rule.severity)}`}>{detectionSeverityLabel(rule.severity)}</span>
      <span className="text-zinc-600 group-open:rotate-180">⌄</span>
    </summary>
    <div className="border-t border-zinc-800 p-4 space-y-3">
      {day && <div className="review-tabs" role="group" aria-label="Rule details">
        {["Overview","Rule","History"].map(name => <button key={name} aria-pressed={section === name} onClick={() => switchTo(name)}>{name}</button>)}
      </div>}
      {locked && <p role="status">Approved version is locked.</p>}
      <div hidden={day && section !== "Overview"} className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-500"><span>From <Link className="text-zinc-300 hover:underline" href={`/workspace/${rule.investigationId}`}>{rule.investigationTitle}</Link></span><span>{rule.metadata?.mapping_profile ?? "generic"} v{rule.metadata?.mapping_version ?? "1"} · {rule.validation.level ?? "structural"} · {rule.review_status}</span></div>
      <div className="flex flex-wrap gap-2 text-xs"><span className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-1 text-sky-300">Quality {rule.quality?.score ?? "—"}/100 · {(rule.quality?.band ?? "do_not_deploy").replaceAll("_", " ")}</span><span className="rounded border border-zinc-700 px-2 py-1 text-zinc-400">Evidence {(rule.freshness?.status ?? "unknown").replaceAll("_", " ")}</span></div>
      {(rule.quality?.deductions.length ?? 0) > 0 && <ul className="list-disc space-y-1 pl-5 text-xs text-amber-300">{rule.quality?.deductions.map((item) => <li key={item}>{item}</li>)}</ul>}
      {actionError && <RecoveryPanel message={actionError} retained />}
      <dl className="rule-facts">
        <div><dt>Validation</dt><dd>{check}</dd></div>
        <div><dt>Mapping</dt><dd>{rule.metadata?.mapping_profile ?? "Not recorded"} {rule.metadata?.mapping_version}</dd></div>
        <div><dt>Evidence</dt><dd>{rule.source_finding_ids.length} supporting findings</dd></div>
        <div><dt>Exclusions</dt><dd>{rule.metadata?.excluded === "true" ? "Excluded" : "None"}</dd></div>
      </dl>
      {rule.validation.messages?.map((message,i) => <p key={i}>{message}</p>)}
      {rule.description && <p className="text-sm text-zinc-400">{rule.description}</p>}
      </div>
      <pre hidden={day && section !== "Rule"} className="max-h-[420px] overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs leading-5 text-zinc-300">{rule.content || "No rule content was generated."}</pre>
      {day ? section === "History" && <VersionCompare key={versions.length} versions={versions} download={downloadVersion} /> :
        <details><summary>Version history ({versions.length})</summary><VersionCompare key={versions.length} versions={versions} download={downloadVersion} /></details>}
      <div hidden={day && section === "History"} className="space-y-3">
      {invalid && <p>Fix validation errors before reviewing or approving this rule.</p>}
      <div className="flex flex-wrap gap-2"><CopyButton value={rule.content} label="Copy rule" className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800" /><button type="button" onClick={download} className="rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800">Download</button><button type="button" disabled={actionBusy || locked} onClick={() => void performAction(toggleExclusion)} className="rounded-lg border border-amber-500/30 px-3 py-1.5 text-xs text-amber-300 hover:bg-amber-500/10">{rule.metadata?.excluded === "true" ? "Restore" : "Exclude"}</button><button type="button" disabled={actionBusy || locked || invalid || rule.metadata?.excluded === "true"} onClick={() => void performAction(() => review("reviewed"))} className="rounded-lg border border-sky-500/30 px-3 py-1.5 text-xs text-sky-300 hover:bg-sky-500/10">Mark reviewed</button><button type="button" disabled={actionBusy || locked || invalid || rule.metadata?.excluded === "true"} onClick={() => void performAction(() => review("approved"))} className="rounded-lg border border-emerald-500/30 px-3 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/10">Approve</button><button type="button" disabled={actionBusy || locked} onClick={() => void performAction(() => review("rejected"))} className="rounded-lg border border-red-500/30 px-3 py-1.5 text-xs text-red-300 hover:bg-red-500/10">Reject</button></div>
      {mobile ? <>
        <button className="compare-link" onClick={() => {
          noteSheet.current?.showModal();
          noteSheet.current?.querySelector("textarea")?.focus();
        }}>Review note</button>
        <dialog ref={noteSheet} className="mobile-panel" aria-label="Review note">
          <div className="mobile-panel-body">
            <SheetGrip />
            <div className="mobile-panel-title"><h2>Review note</h2>
              <button type="button" aria-label="Close review note" onClick={() => noteSheet.current?.close()}>×</button>
            </div>
            <textarea className="w-full rounded-xl border p-3 mb-3" aria-label="Analyst note" rows={3}
              value={note} onChange={e => setNote(e.target.value)} readOnly={locked} placeholder="Add a review note…" />
            {actionError && <p role="alert">{actionError}</p>}
            {!locked && <button className="save-review-note" disabled={actionBusy} onClick={() => void performAction(saveNote)}>Save note</button>}
          </div>
        </dialog>
      </> : <div className="rounded-xl border border-zinc-800 bg-zinc-950 p-3"><label htmlFor={`note-${rule.id}`} className="text-xs font-medium text-zinc-300">Analyst note</label><textarea id={`note-${rule.id}`} disabled={locked} value={note} onChange={(e) => setNote(e.target.value)} rows={2} placeholder="Record tuning decisions, exceptions, or review context…" className="mt-2 w-full rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-xs text-zinc-300 placeholder-zinc-600" /><button type="button" disabled={actionBusy || locked} onClick={() => void performAction(saveNote)} className="mt-2 rounded-lg border border-zinc-700 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800">{noteSaved ? "Saved" : "Save note"}</button></div>}
      {day && section === "Overview" && <button className="compare-link" onClick={() => switchTo("History")}>Compare versions</button>}
      <div hidden={day && section !== "Rule"} className="rounded-xl border border-zinc-800 bg-zinc-950 p-3"><p className="text-xs font-medium text-zinc-300">Offline sample test</p><p className="mt-1 text-[11px] text-zinc-600">One JSON log per line. This never contacts a SIEM.</p><textarea value={sample} onChange={(e) => setSample(e.target.value)} rows={3} className="mt-2 w-full rounded-lg border border-zinc-800 bg-zinc-900 p-2 font-mono text-xs text-zinc-300" /><button onClick={runTest} className="mt-2 rounded-lg border border-indigo-500/30 px-3 py-1.5 text-xs text-indigo-300 hover:bg-indigo-500/10">Test samples</button>{testResult && <p className="mt-2 text-xs text-zinc-400">{testResult}</p>}</div>
      </div>
    </div>
  </details>;
}
