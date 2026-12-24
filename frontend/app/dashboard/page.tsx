"use client";

import {ProviderOverview} from "@/components/dashboard/ProviderOverview";
import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";

import {
  systemConfig,
  systemHealth,
  systemUsage,
  type ConfigStatusResponse,
  type SystemHealthResponse,
  type UsageResponse,
} from "@/lib/api";
import { formatTimestamp } from "@/lib/dashboard";
import { ApiConsumptionTab } from "@/components/dashboard/ApiConsumptionTab";
import { ConfigurationTab } from "@/components/dashboard/ConfigurationTab";
import { useMobileDaybreak } from "@/components/Appearance";
import { DashboardTabs } from "@/components/dashboard/DashboardTabs";
import { SystemHealthTab } from "@/components/dashboard/SystemHealthTab";
import { LoadingRows } from "@/components/ui/Skeleton";

// Read-only: refreshing this page never triggers an investigation, a
// detection generation, or an AI call. Auto-refresh is capped well above the
// "no faster than 30-60s" floor.
const AUTO_REFRESH_MS = 60_000;

type Section = "health" | "usage" | "config";
type DashboardData = {health: SystemHealthResponse; usage: UsageResponse; config: ConfigStatusResponse};
const requests = {health: systemHealth, usage: systemUsage, config: systemConfig};
const labels = {health: "Service health", usage: "API consumption", config: "Configuration"};
const sections = Object.keys(requests) as Section[];

export default function DashboardPage() {
  const [state, setState] = useState<Partial<DashboardData>>({});
  const [pending, setPending] = useState<Section[]>(sections);
  const [errors, setErrors] = useState<Section[]>([]);
  const [updated, setUpdated] = useState("");
  const [activeTab, setActiveTab] = useState("health");
  const controllers = useRef<Partial<Record<Section, AbortController>>>({});
  const load = useCallback((targets = sections) => {
    for (const key of targets) {
      if (controllers.current[key]) continue;
      const controller = new AbortController();
      controllers.current[key] = controller;
      setPending(old => old.includes(key) ? old : [...old, key]);
      void requests[key](controller.signal).then(value => {
        if (controller.signal.aborted) return;
        setState(old => ({...old, [key]: value}));
        setErrors(old => old.filter(name => name !== key));
        setUpdated(new Date().toISOString());
      }).catch(() => {
        if (!controller.signal.aborted) setErrors(old => old.includes(key) ? old : [...old, key]);
      }).finally(() => {
        if (controller.signal.aborted) return;
        delete controllers.current[key];
        setPending(old => old.filter(name => name !== key));
      });
    }
  }, []);

  function placeholder(key: Section) {
    return pending.includes(key) ? <LoadingRows rows={1} label={"Loading " + labels[key]} /> :
      <p className="text-sm text-zinc-400">{labels[key]} unavailable</p>;
  }

  useEffect(() => {
    const active = controllers.current;
    if (new URLSearchParams(location.search).get("tab") === "config") setActiveTab("config");
    load();
    const interval = setInterval(() => { if (!document.hidden) load(); }, AUTO_REFRESH_MS);
    const refreshWhenVisible = () => {
      if (document.visibilityState === "visible") void load();
    };
    window.addEventListener("focus", refreshWhenVisible);
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      clearInterval(interval);
      window.removeEventListener("focus", refreshWhenVisible);
      document.removeEventListener("visibilitychange", refreshWhenVisible);
      for (const key of sections) { active[key]?.abort(); delete active[key]; }
    };
  }, [load]);

  const mobile = useMobileDaybreak();
  const overview = <>
        <DashboardGroup name="Summary">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3" aria-label="Operational summary">
            {state.usage ? <><Kpi label="Investigations" value={state.usage.investigations.executed} detail={`${state.usage.investigations.avg_duration_ms ?? "—"} ms avg`} />
            <Kpi label="Avg findings" value={state.usage.investigations.avg_findings ?? "—"} detail={`${state.usage.investigations.avg_confidence ?? "—"} confidence`} />
            <Kpi label="Detection rules" value={state.usage.detection_engineering.generated_total} detail={`${state.usage.detection_engineering.avg_generation_ms ?? "—"} ms avg`} />
            </> : <div className="col-span-2 lg:col-span-3">{placeholder("usage")}</div>}
            {state.config ? <Kpi label="Configured sources" value={state.config.threat_intelligence.filter((item) => item.configured).length} detail={`${state.config.threat_intelligence.length} total providers`} /> : placeholder("config")}
          </div>
        </DashboardGroup>
        <DashboardGroup name="Overview">
          <div className="grid gap-3 lg:grid-cols-3">
            {state.health ? <ServiceOverview services={state.health.services} /> : placeholder("health")}
            {state.usage ? <DetectionOverview data={state.usage.detection_engineering} /> : placeholder("usage")}
            <QuickLinks />
          </div>
        </DashboardGroup>
  </>;
  return (
    <main className="min-h-screen px-4 py-10 sm:py-14">
      <div className="w-full max-w-5xl mx-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Link
              href="/"
              className="text-xs text-zinc-500 hover:text-zinc-300 transition-colors"
            >
              ← Back to Search
            </Link>
            <h1 className="text-2xl font-semibold text-white tracking-tight mt-1">
              {mobile ? "Dashboard" : "Operational Dashboard"}
            </h1>
            <p className="text-zinc-500 text-sm mt-1">
              System health, API consumption, and configuration status. Read-only.
            </p>
          </div>
          <div className="flex items-center gap-3">
            {updated && (
              <span className="text-xs text-zinc-600">
                Latest update {formatTimestamp(updated)}
              </span>
            )}
            <button
              onClick={() => load()} disabled={pending.length > 0}
              className="text-xs font-medium text-zinc-300 bg-zinc-800 hover:bg-zinc-700 border border-zinc-700 rounded-xl px-4 py-2 transition-colors"
            >
              {pending.length ? "Updating…" : "Refresh"}
            </button>
          </div>
        </header>

        {errors.map(key => <div key={key} role="alert" className="rounded-xl border border-amber-500/30 p-3 text-sm text-amber-300">
          {labels[key]} could not update. {state[key] && "Showing the previous data."}
          <button className="ml-3 underline" disabled={pending.includes(key)} onClick={() => load([key])}>Retry {labels[key]}</button>
        </div>)}
        {!mobile && overview}
          {(() => {
            if (!state.health) return null;
            const warnings = state.health.services.filter((service) => service.status === "degraded" || service.status === "offline");
            return warnings.length > 0 ? <div className="rounded-xl border border-amber-500/20 bg-amber-500/5 px-4 py-3 text-xs text-amber-300/90" role="status"><span className="font-semibold">Attention needed:</span> {warnings.map((warning) => `${warning.display_name} (${warning.status})`).join(" · ")}</div> : null;
          })()}
          <DashboardTabs
            idPrefix="dashboard"
            activeKey={activeTab}
            onChange={setActiveTab}
            tabs={[
              {
                key: "health",
                label: mobile ? "Health" : "System Health",
                content: <>{state.usage?.threat_intelligence && <ProviderOverview providers={state.usage.threat_intelligence}/>}{mobile && overview}{state.health ? <SystemHealthTab data={state.health} /> : placeholder("health")}</>,
              },
              {
                key: "usage",
                label: mobile ? "API usage" : "API Consumption",
                content: state.usage ? <ApiConsumptionTab data={state.usage} /> : placeholder("usage"),
              },
              {
                key: "config",
                label: mobile ? "Setup" : "Configuration",
                content: state.config ? <ConfigurationTab data={state.config} providers={state.usage?.threat_intelligence} /> : placeholder("config"),
              },
            ]}
          />
      </div>
    </main>
  );
}

function Kpi({ label, value, detail }: { label: string; value: string | number; detail: string }) {
  return <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-4"><p className="text-[10px] uppercase tracking-wider text-zinc-600">{label}</p><p className="text-2xl font-semibold text-white mt-2">{value}</p><p className="text-[11px] text-zinc-500 mt-1">{detail}</p></div>;
}

function ServiceOverview({ services }: { services: SystemHealthResponse["services"] }) {
  return <section className="rounded-2xl border border-zinc-800 bg-zinc-900 p-4"><div className="flex items-center justify-between"><h2 className="text-sm font-semibold text-zinc-200">Service health</h2><span className="text-[11px] text-zinc-500">{services.length ? `${services.filter((item) => item.status === "healthy").length}/${services.length} healthy` : "No services reported"}</span></div><div className="mt-3 space-y-2">{services.slice(0, 4).map((service) => <div key={service.name} className="flex items-center justify-between gap-2 text-xs"><span className="truncate text-zinc-400">{service.display_name}</span><span className={`rounded-full px-2 py-0.5 text-[10px] ${service.status === "healthy" ? "bg-emerald-500/10 text-emerald-300" : service.status === "disabled" ? "bg-zinc-800 text-zinc-500" : "bg-amber-500/10 text-amber-300"}`}>{service.status}</span></div>)}</div></section>;
}

function DetectionOverview({ data }: { data: UsageResponse["detection_engineering"] }) {
  const formats = Object.entries(data.by_language).sort(([, a], [, b]) => b - a).slice(0, 4);
  return <section className="rounded-2xl border border-zinc-800 bg-zinc-900 p-4"><div className="flex items-center justify-between"><h2 className="text-sm font-semibold text-zinc-200">Detection output</h2><Link href="/detections" className="text-[11px] text-sky-400 hover:underline">Open workspace</Link></div>{formats.length ? <div className="mt-3 space-y-2">{formats.map(([language, count]) => <div key={language} className="flex items-center justify-between text-xs"><span className="font-mono text-zinc-400">{language}</span><span className="text-zinc-200">{count}</span></div>)}</div> : <p className="mt-3 text-xs text-zinc-500">No detections generated yet.</p>}</section>;
}

function QuickLinks() {
  return <section className="rounded-2xl border border-zinc-800 bg-zinc-900 p-4"><h2 className="text-sm font-semibold text-zinc-200">Quick access</h2><div className="mt-3 grid gap-2"><Link href="/workspace" className="rounded-lg border border-zinc-800 bg-zinc-950/40 px-3 py-2 text-xs text-zinc-400 hover:border-zinc-700 hover:text-zinc-200">Investigation Workspace <span className="float-right">→</span></Link><Link href="/detections" className="rounded-lg border border-zinc-800 bg-zinc-950/40 px-3 py-2 text-xs text-zinc-400 hover:border-zinc-700 hover:text-zinc-200">Detection Workspace <span className="float-right">→</span></Link></div></section>;
}

function DashboardGroup({name, children}: {name: string; children: React.ReactNode}) {
  const key = "threatlens:dashboard:v1:" + name;
  const [open, setOpen] = useState(true);
  useEffect(() => {
    try { setOpen(localStorage.getItem(key) !== "collapsed"); } catch { /* Optional preference */ }
  }, [key]);
  return <section>
    <button type="button" className="mb-2 text-sm font-semibold" aria-expanded={open} onClick={() => {
      setOpen(!open);
      try { localStorage.setItem(key, open ? "collapsed" : "open"); } catch { /* Session only */ }
    }}>{name} <span aria-hidden>{open ? "−" : "+"}</span></button>
    {open && children}
  </section>;
}
