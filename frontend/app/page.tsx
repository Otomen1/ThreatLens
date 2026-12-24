"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { useAppearance } from "@/components/Appearance";
import { MobileSheet, useMobileDaybreak } from "@/components/ui/MobileSheet";
import { DayIcon } from "@/components/DaybreakNav";
import { BatchWorkspace } from "@/components/batch/BatchWorkspace";
import { InvestigationWorkspace } from "@/components/InvestigationWorkspace";
import { useBatchInvestigation } from "@/hooks/useBatchInvestigation";
import { StartPanel } from "@/components/experience/StartPanel";
import { SearchProgress } from "@/components/experience/SearchProgress";
import { RecoveryPanel } from "@/components/ui/RecoveryPanel";
import { DataLocation } from "@/components/ui/DataLocation";
import { readPreferences, writePreferences } from "@/lib/experiencePreferences";

export default function HomePage() {
  const mobile = useMobileDaybreak();
  const day = useAppearance() === "daybreak";
  const [listMode, setListMode] = useState(false);
  const searchRef = useRef<HTMLTextAreaElement>(null);
  const [query, setQuery] = useState(() => {
    if (typeof window === "undefined") return "";
    return new URLSearchParams(window.location.search).get("q") ?? "";
  });
  const pasteVersion = useRef(0);
  const [pasteError, setPasteError] = useState("");
  function changeQuery(value: string) {
    pasteVersion.current++;
    setPasteError("");
    setQuery(value);
  }
  async function pasteIndicators() {
    const version = ++pasteVersion.current;
    const input = searchRef.current;
    try {
      const value = await navigator.clipboard.readText();
      if (!input || input !== searchRef.current || version !== pasteVersion.current) return;
      if (!value.trim()) {
        setPasteError("No text on the clipboard.");
        return;
      }
      input.setRangeText(value, input.selectionStart, input.selectionEnd, "end");
      changeQuery(input.value);
      if (input.value.includes("\n")) setListMode(true);
      input.focus();
    } catch {
      if (version === pasteVersion.current) setPasteError("Clipboard unavailable. Press and hold the field to paste manually.");
    }
  }
  const [timestamp, setTimestamp] = useState("");
  const [scanMode, setScanMode] = useState<"fast" | "standard" | "full">("standard");
  const [excludedProviders, setExcludedProviders] = useState<string[]>([]);
  const batch = useBatchInvestigation();
  const loading = batch.previewing || batch.running;
  const current = batch.preview?.entities.length === 1 ? batch.rows[0]?.investigation ?? null : null;
  const result = current ?? batch.previousResult;
  const retained = Boolean(result && !current);

  useEffect(() => {
    const mode = new URLSearchParams(window.location.search).get("scan_mode");
    setScanMode(mode === "fast" || mode === "standard" || mode === "full" ? mode : readPreferences().scanMode);
    if (new URLSearchParams(window.location.search).get("focus") === "search") searchRef.current?.focus();
  }, []);

  const runSearch = useCallback(async () => {
    pasteVersion.current++;
    const trimmed = query.trim();
    if (!trimmed) return;

    await batch.prepare(trimmed, { scanMode, excludedProviders });
    setTimestamp(new Date().toLocaleString("en-US", { month: "short", day: "numeric", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }));
  }, [query, batch, scanMode, excludedProviders]);

  return (
    <main data-results={Boolean(result || batch.preview)} className="search-page min-h-screen flex flex-col items-center px-4 py-12 sm:py-20">
      {/* Search controls — kept narrow */}
      <div className="search-panel w-full max-w-2xl space-y-8">
        {/* Logo + heading */}
        {day ? <div className="day-intro">
          {!result && !batch.preview && <span className="day-kicker">Personal workspace</span>}
          <h1>{result || batch.preview ? "Check another item" : "What would you like to check?"}</h1>
          <p>Check a link, IP address, domain, file hash or CVE against your sources.</p>
        </div> : <div className="text-center space-y-3">
          <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl bg-zinc-800 border border-zinc-700 mb-2">
            <svg
              width="24"
              height="24"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinecap="round"
              strokeLinejoin="round"
              className="text-zinc-300"
            >
              <circle cx="11" cy="11" r="8" />
              <path d="m21 21-4.35-4.35" />
              <path d="M11 8v6M8 11h6" />
            </svg>
          </div>
          <h1 className="text-3xl font-semibold text-white tracking-tight">
            ThreatLens
          </h1>
          <p className="text-zinc-500 text-sm leading-relaxed max-w-md mx-auto">
            Search any indicator, technique, actor, or vulnerability.
            <br />
            Understand it instantly.
          </p>
        </div>}

        {/* Search box */}
        <div className="search-entry relative">
          <div className="flex items-center bg-zinc-900 border border-zinc-800 rounded-2xl overflow-hidden transition-colors focus-within:border-zinc-600">
            <svg
              width="16"
              height="16"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              className="absolute left-5 text-zinc-600 shrink-0"
            >
              <circle cx="11" cy="11" r="8" />
              <path d="m21 21-4.35-4.35" />
            </svg>
            <textarea
              ref={searchRef}
              data-focus="search"
              value={query}
              onChange={(e) => changeQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  runSearch();
                }
              }}
              placeholder={day ? listMode ? "Paste up to 20 items, one per line…" : mobile ? "Paste a link, IP or hash" : "Paste or type here…" : "Paste one or more IOCs — IPs, domains, URLs, hashes…"}
              aria-label="Search one or more IOCs"
              autoFocus={!day}
              spellCheck={false}
              autoComplete="off"
              rows={day ? listMode ? 5 : mobile ? 2 : 1 : 3}
              className="w-full resize-y bg-transparent pl-12 pr-28 py-4 text-white placeholder-zinc-700 text-sm focus:outline-none font-mono"
            />
            {mobile && <button className="paste-indicators" type="button" disabled={loading} aria-label="Paste from clipboard" onClick={pasteIndicators}>
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" aria-hidden="true">
                <path d="M8 5H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2M9 12h6M9 16h4"/>
                <rect x="8" y="2" width="8" height="5" rx="2"/>
              </svg>
            </button>}
            {!mobile && <button
              onClick={runSearch}
              disabled={loading || !query.trim()}
              className="absolute right-3 bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 text-zinc-300 text-xs font-medium px-4 py-2 rounded-xl transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
            >
              {loading ? "Searching…" : day ? <>{!mobile && "Check "}<DayIcon name="arrow" /></> : "Search"}
            </button>}
          </div>
          {pasteError && <p role="status" className="mt-2 text-sm">{pasteError}</p>}
          {loading && <SearchProgress stage={batch.previewing ? "Extracting input" : "Investigating"} startedAt={batch.startedAt} cancel={batch.cancel} />}
          {(!day || listMode) && <p className="mt-2 text-center text-[11px] text-zinc-600">Paste free-form notes or a list; ThreatLens extracts up to 20 supported IOCs. Press Enter to search, Shift+Enter for a new line.</p>}
        </div>

        {mobile && <div className="phone-modes" role="group" aria-label="Quick mode">
          {(["fast", "standard", "full"] as const).map(mode => <button type="button" key={mode} aria-pressed={scanMode === mode}
            onClick={() => { setScanMode(mode); writePreferences({ scanMode: mode }); }}>{mode}</button>)}
        </div>}
        <ScanOptions mobile={mobile} excluded={excludedProviders.length}>
          <label className="text-zinc-500">{day && <DayIcon name="settings" />}<span className={day ? "sr-only" : undefined}>Scan mode </span><select value={scanMode} onChange={(event) => { const mode = event.target.value as typeof scanMode; setScanMode(mode); writePreferences({ scanMode: mode }); }} className="ml-2 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-2 text-zinc-200"><option value="fast">Fast</option><option value="standard">Standard</option><option value="full">Full</option></select></label>
          {day && <button type="button" aria-pressed={listMode} onClick={() => {
            setListMode(!listMode);
            searchRef.current?.closest(".search-panel")?.querySelector<HTMLDialogElement>("dialog[open]")?.close();
            searchRef.current?.focus();
          }}><DayIcon name="list" />{listMode ? "Compact input" : "Check a list"}</button>}
          <details className="relative"><summary className="cursor-pointer rounded-lg border border-zinc-800 px-3 py-2 text-zinc-400">{day ? "Skip sources" : "Provider exclusions"} ({excludedProviders.length})</summary><div className="absolute right-0 z-20 mt-2 w-52 space-y-2 rounded-xl border border-zinc-800 bg-zinc-950 p-3 shadow-xl">{["malwarebazaar", "urlhaus", "abuseipdb", "otx", "virustotal"].map((provider) => <label key={provider} className="flex items-center gap-2 text-zinc-300"><input type="checkbox" checked={excludedProviders.includes(provider)} onChange={(event) => setExcludedProviders((current) => event.target.checked ? [...current, provider] : current.filter((item) => item !== provider))} />{provider}</label>)}</div></details>
        </ScanOptions>
        {mobile && <>
          <button className="phone-primary" type="button" onClick={runSearch} disabled={loading || !query.trim()}>
            {loading ? "Searching…" : "Investigate"}
          </button>
          <button className="phone-list" type="button" onClick={() => { setListMode(!listMode); searchRef.current?.focus(); }}>
            <DayIcon name="list" />{listMode ? "Compact input" : "Check multiple indicators"}<DayIcon name="right" />
          </button>
        </>}

        {batch.recoverable && !batch.preview && <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 p-4 text-sm text-sky-200"><p>A previous batch can be recovered.</p><div className="mt-3 flex gap-2"><button onClick={batch.resume} className="rounded-lg bg-sky-600 px-3 py-2 text-xs text-white">Resume previous batch</button><button onClick={batch.discardRecovery} className="rounded-lg border border-sky-500/30 px-3 py-2 text-xs">Discard</button></div></div>}

        {/* Error */}
        {batch.recoverable && <DataLocation kind="Browser-local" detail="Batch recovery expires after 24 hours; it is not a saved investigation." />}
        {batch.error && (
          <RecoveryPanel message={batch.error} retained={retained} />
        )}

        {/* Entity type hints (shown before the first search) */}
        {!result && !batch.preview && !batch.error && (!day || listMode) && (
          <div className="flex flex-wrap justify-center gap-2">
            {[
              "IP Address",
              "Domain",
              "File Hash",
              "CVE",
              "MITRE Technique",
              "Malware Family",
              "Threat Actor",
              "Registry Key",
            ].map((type) => (
              <span
                key={type}
                className="px-3 py-1 bg-zinc-900 border border-zinc-800 rounded-full text-zinc-600 text-xs"
              >
                {type}
              </span>
            ))}
          </div>
        )}
      </div>

      {!result && !batch.preview && !loading && <div className="start-container mt-8 w-full max-w-2xl"><StartPanel /></div>}

      {/* Investigation workspace — wider than the search box */}
      {result && (
        <div className="w-full max-w-5xl mt-10">
          {retained && <p role="status" className="mb-3 text-amber-300">Previous result: {result.entity.normalized_value}. {loading ? "Updating…" : "Retained; not a result for the new query."}</p>}
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 p-3 text-xs text-zinc-400"><span>{result.cache?.status === "hit" ? `Cached result · ${result.cache.age_seconds ?? 0}s old` : result.cache?.status === "bypassed" ? "No new result cached" : "Provider result"}</span><span>· {result.scan_mode ?? "standard"} scan · {result.routed_providers?.length ?? result.threat_intelligence.providers.length} TI providers</span><button disabled={loading} onClick={() => void batch.prepare(result.entity.normalized_value, { scanMode, excludedProviders, refresh: true })} className="ml-auto underline text-sky-300">Refresh now</button></div>
          <InvestigationWorkspace key={result.investigation_id} data={result} timestamp={result.investigation_summary?.generated_at ?? timestamp} onInvestigateRelated={(related) => { changeQuery(related); void batch.prepare(related, { scanMode: "standard" }); }} />
        </div>
      )}

      {batch.preview?.entities.length === 1 && batch.rows[0]?.state === "failed" && (
        <div className="mt-4"><RecoveryPanel message={batch.rows[0].error ?? "Investigation failed."} retained={retained} consumesQuota retryAt={batch.rows[0].retryAt} onRetry={batch.rows[0].retryable ? () => void batch.retry([0]) : undefined} /></div>
      )}

      {batch.preview && batch.preview.entities.length > 1 && !batch.error && <BatchWorkspace preview={batch.preview} rows={batch.rows} setRows={batch.setRows} running={batch.running} timestamp={timestamp} onStart={(entities) => void batch.start(entities)} onRetry={(indexes) => void batch.retry(indexes)} onCancel={batch.cancel} onClear={batch.clear} />}
    </main>
  );
}

function ScanOptions({ mobile, excluded, children }: {
  mobile: boolean; excluded: number; children: React.ReactNode;
}) {
  const options = <div className="search-options flex flex-wrap items-center justify-center gap-3 text-xs">{children}</div>;
  if (!mobile) return options;
  return <MobileSheet title="Scan options" className="mobile-mode" trigger={<>
    <DayIcon name="settings" />Choose providers{excluded > 0 && " · " + excluded + " skipped"}<DayIcon name="down"/>
  </>}>{options}</MobileSheet>;
}
