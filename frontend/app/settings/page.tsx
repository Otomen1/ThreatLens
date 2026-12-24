"use client";

import { DayIcon } from "@/components/DaybreakNav";
import { useMobileDaybreak, useAppearance } from "@/components/Appearance";
import { useState } from "react";
import Link from "next/link";
import { downloadBackup, getBackupHistory, restoreBackup, testBackup, validateBackup, type BackupHistoryEntry, type BackupPreview } from "@/lib/api";
import { getFeedSources, type FeedSource } from "@/lib/api/threatFeed";
import { getIocSources, type IocSource } from "@/lib/api/iocReports";
import { useToast } from "@/components/ui/ToastProvider";
import { PhonePreferences } from "@/components/experience/PhonePreferences";
import { InstallApp } from "@/components/InstallApp";
import { AppearancePicker } from "@/components/Appearance";
import { ExperienceSettings } from "@/components/experience/ExperienceSettings";
import { useRetryableResource } from "@/hooks/useRetryableResource";
import { ResourceNotice } from "@/components/ui/ResourceNotice";
import { PrivateLocalDataControls } from "@/components/experience/PrivateLocalDataControls";

const loadHistory = async () => {
  const result = await getBackupHistory();
  if (!Array.isArray(result.entries)) throw new Error("Unavailable backup activity");
  return result.entries;
};
const loadFeedSources = async () => {
  const result = await getFeedSources();
  if (!Array.isArray(result)) throw new Error("Unavailable source status");
  return result;
};
const loadIocSources = async () => {
  const result = await getIocSources();
  if (!Array.isArray(result)) throw new Error("Unavailable source status");
  return result;
};

export default function SettingsPage() {
  const mobile = useMobileDaybreak();
  const day = useAppearance() === "daybreak";
  const { notify } = useToast();
  const [filename, setFilename] = useState("");
  const [mergeConsent, setMergeConsent] = useState(false);
  const [bundle, setBundle] = useState<unknown>(null);
  const [preview, setPreview] = useState<BackupPreview | null>(null);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const historyRead = useRetryableResource<BackupHistoryEntry[]>(loadHistory, []);
  const feedRead = useRetryableResource<FeedSource[]>(loadFeedSources, []);
  const iocRead = useRetryableResource<IocSource[]>(loadIocSources, []);
  const history = historyRead.data;
  const feedSources = feedRead.data;
  const iocSources = iocRead.data;
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [legacyConfirmed, setLegacyConfirmed] = useState(false);


  async function verifyTestRestore() {
    if (!bundle || !preview?.valid) return;
    setBusy(true);
    try {
      const result = await testBackup(bundle);
      setMessage(result.valid ? "Test restore passed in isolated memory. Your live data was not changed." : result.errors.join(" "));
      historyRead.retry();
    } catch { setMessage("Test restore could not be completed."); }
    finally { setBusy(false); }
  }

  async function chooseFile(file: File | undefined) {
    setFilename(file?.name ?? ""); setBundle(null); setMergeConsent(false);
    setPreview(null); setLegacyConfirmed(false); setConfirmRestore(false);
    setMessage("");
    if (!file) return;
    if (file.size > 10_000_000) { setMessage("Choose a backup smaller than 10 MB."); return; }
    setBusy(true);
    try {
      const parsed = JSON.parse(await file.text()) as unknown;
      setBundle(parsed);
      setPreview(await validateBackup(parsed));
    } catch (error) {
      setBundle(null);
      setMessage(error instanceof SyntaxError ? "This file does not contain valid JSON." : "Could not validate the backup. Check the file and your connection before trying again.");
    } finally {
      setBusy(false);
    }
  }

  async function restore() {
    if (!bundle || !preview?.valid) return;
    if (!confirmRestore || !mergeConsent || busy || (preview.legacy_confirmation_required && !legacyConfirmed)) return;
    setConfirmRestore(false); setMergeConsent(false);
    try {
      setBusy(true);
      const result = await restoreBackup(bundle, Boolean(preview?.legacy_confirmation_required && legacyConfirmed));
      setMessage(`Restore complete: ${result.investigations_added + result.cases_added} added, ${result.investigations_updated + result.cases_updated} updated, ${result.investigations_skipped + result.cases_skipped} kept.`);
      setPreview(null); setBundle(null);
      try { localStorage.removeItem("threatlens:navigation-summary:v1"); } catch { /* Optional local hint */ }
      window.dispatchEvent(new Event("threatlens:navigation-summary-invalidated"));
      notify("Backup restored with a safe merge.");
      historyRead.retry();
    } catch {
      setMessage("Restore did not finish. Local-file mode may have merged some records; inspect Workspace before retrying. Nothing was intentionally deleted.");
      notify("Backup restore failed; no records were intentionally deleted.", "error");
    } finally {
      setBusy(false);
    }
  }

  async function download() {
    setBusy(true);
    try {
      const blob = await downloadBackup();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "threatlens-backup.json";
      anchor.click();
      URL.revokeObjectURL(url);
      setMessage("Backup downloaded.");
      notify("Backup downloaded.");
    } catch {
      setMessage("Backup download failed.");
      notify("Backup download failed.", "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="min-h-screen px-4 py-10 sm:py-14">
      <div className="mx-auto max-w-3xl space-y-6">
        <header><h1 className="text-2xl font-semibold">Settings</h1><p className="mt-1 text-sm text-zinc-500">{mobile ? "Manage your preferences, sources and personal data." : "Manage portable copies of your ThreatLens data."}</p></header>
        {day && <nav aria-label="Settings sections" className="day-settings-links">
          {mobile ? <>
            {([
              ["Personal", [["#appearance","Appearance","settings"],["#experience","Preferences","list"],["#mobile-app","Mobile app","grid"]]],
              ["Intelligence", [["/dashboard?tab=config","Providers","globe"],["#sources","Threat Feed","feed"],["#monitoring","Monitoring","cti"],["/identity","Identity","user"]]],
              ["Data", [["#privacy","Privacy","shield"],["#backups","Backup & restore","folder"]]],
            ] as const).map(([label,items]) => <div className="settings-group" key={label}>
              <h2>{label}</h2>
              {items.map(([href,title,icon]) => <Link key={href} href={href}><DayIcon name={icon}/>{title}<DayIcon name="right"/></Link>)}
            </div>)}
          </> : <>
          <a href="#monitoring">Monitoring</a><a href="#appearance">Appearance & preferences</a>
          <a href="#privacy">Local data</a><a href="#backups">Backups</a><a href="#sources">Feed sources</a></>}
        </nav>}
        <section id="monitoring" className="settings-tile space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900 p-5"><h2 className="font-medium">CTI monitoring</h2><p className="text-sm text-zinc-400">Manage collection, source validation, free-credit protection and collection history.</p><Link href="/settings/cti" className="inline-block text-sm text-sky-300 underline">Open monitoring settings</Link></section>
        <ResourceNotice name="IOC source status" {...iocRead} />
        <section className="settings-tile space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900 p-5"><h2 className="font-medium">IOC Reports source diagnostics</h2><p className="text-xs text-zinc-500">Passive repository collection only. No IOC is queried or scanned. SophosLabs importing awaits redistribution review.</p>{iocSources.map((source) => <div key={source.vendor} className="rounded-lg border border-zinc-800 p-3 text-xs text-zinc-400"><a href={source.url} target="_blank" rel="noreferrer" className="text-sky-300">{source.name} ↗</a><p>{source.status.replaceAll("_", " ")} · {source.pending} pending · {source.skipped} skipped</p><p>Last success: {source.last_success_at ? new Date(source.last_success_at).toLocaleString() : "Not supplied"}</p>{source.safe_error && <p className="text-amber-300">{source.safe_error}</p>}</div>)}</section>
        <section id="appearance" className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-zinc-800 bg-zinc-900 p-5">
          <div><h2 className="font-medium">Appearance</h2>
            <p className="mt-1 text-sm text-zinc-400">Choose your interface for this browser. Your saved work stays the same.</p>
          </div>
          <AppearancePicker settings />
        </section>
        <div id="mobile-app"><InstallApp /></div>
        {mobile && <PhonePreferences />}
        <ExperienceSettings />
        <div id="privacy"><PrivateLocalDataControls /></div>
        <section id="backups" data-focus="backup" tabIndex={-1} className="space-y-5 rounded-2xl border border-zinc-800 bg-zinc-900 p-5">
          <div><h2 className="font-medium text-white">{mobile ? "Backup & restore" : "Data Management"}</h2><p className="mt-1 text-sm text-zinc-500">Backups contain investigations, detection history, and cases. API keys and passwords are never included.</p></div>
          {mobile && <dl className="ops-list">
            <dt>Saved workspace</dt><dd>Investigations, rules and cases</dd>
            <dt>This device · excluded from backups</dt><dd>Bookmarks, preferences, email history and batch recovery</dd>
          </dl>}
          <button disabled={busy} type="button" onClick={() => void download()} className="inline-flex rounded-lg border border-sky-500/30 px-3 py-2 text-sm text-sky-300 hover:bg-sky-500/10 disabled:opacity-50">Download backup</button>
          <div className="border-t border-zinc-800 pt-5"><label className="block text-sm font-medium text-zinc-200" htmlFor="backup-file">Restore from backup</label><input id="backup-file" className="mt-3 block w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 text-sm" type="file" disabled={busy} accept="application/json,.json" onChange={(event) => { void chooseFile(event.target.files?.[0]); event.target.value = ""; }} /></div>
          {busy && <p className="text-sm text-zinc-400" role="status">Checking backup…</p>}
          {filename && <p className="text-sm break-all">{filename}</p>}
          {preview && <div className={`rounded-xl border p-4 text-sm ${preview.valid ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200" : "border-red-500/30 bg-red-500/10 text-red-200"}`}><h3 className="font-semibold">Restore preview</h3><p>{preview.valid ? "Backup is valid." : "Backup cannot be restored."}</p><p className="mt-1 text-xs opacity-80">{preview.investigations} investigations · {preview.cases} cases · {preview.conflicts} existing records</p>{preview.valid && preview.added != null && <div className="ops-counts">
            <span><b>{preview.added}</b>New</span><span><b>{preview.updated}</b>Newer</span><span><b>{preview.kept}</b>Unchanged</span>
          </div>}{preview.warnings?.map((warning) => <p className="mt-2 text-xs" key={warning}>{warning}</p>)}{preview.errors.map((error) => <p className="mt-1 text-xs" key={error}>{error}</p>)}</div>}
          {preview?.valid && <div className="space-y-3"><div className="flex flex-wrap gap-2"><button disabled={busy} type="button" onClick={() => void verifyTestRestore()} className="rounded-lg border border-sky-500/30 px-3 py-2 text-sm text-sky-300 hover:bg-sky-500/10 disabled:opacity-50">Test restore safely</button><button disabled={busy} type="button" onClick={() => {setMergeConsent(false); setConfirmRestore(true);}} className="rounded-lg bg-emerald-600 px-3 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50">Restore with safe merge</button></div>{confirmRestore && <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4" role="alertdialog" aria-labelledby="restore-confirmation-title"><p id="restore-confirmation-title" className="text-sm font-medium text-amber-100">Merge this backup into ThreatLens?</p><p className="mt-1 text-xs text-amber-200/70">Existing newer records will be kept. Nothing will be deleted.</p><label className="flex items-center gap-2 py-3"><input type="checkbox" checked={mergeConsent} onChange={e => setMergeConsent(e.target.checked)} />Merge these records</label>{preview.legacy_confirmation_required && <label className="mt-3 flex items-center gap-2 text-xs text-amber-100"><input type="checkbox" checked={legacyConfirmed} onChange={(event) => setLegacyConfirmed(event.target.checked)} />This legacy backup has no ownership metadata. I confirm it belongs to me.</label>}<div className="mt-3 flex gap-2"><button disabled={busy || !mergeConsent || Boolean(preview.legacy_confirmation_required && !legacyConfirmed)} type="button" onClick={() => void restore()} className="rounded-lg bg-amber-500 px-3 py-2 text-sm font-medium text-black hover:bg-amber-400">Confirm restore</button><button type="button" onClick={() => setConfirmRestore(false)} className="rounded-lg border border-zinc-700 px-3 py-2 text-sm text-zinc-300 hover:bg-zinc-800">Cancel</button></div></div>}</div>}
          {message && <p className="rounded-xl border border-zinc-800 bg-zinc-950 p-3 text-sm text-zinc-300" role="status">{message}</p>}
          <ResourceNotice name="backup activity" {...historyRead} />
          {history.length > 0 && <div className="border-t border-zinc-800 pt-5"><h3 className="text-sm font-medium text-zinc-200">Recent backup activity</h3><div className="mt-3 space-y-2">{history.slice(0, 6).map((entry) => <div key={`${entry.timestamp}-${entry.operation}`} className="flex items-center justify-between rounded-lg border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs"><span className="capitalize text-zinc-300">{entry.operation} · {entry.status}</span><span className="text-zinc-500">{entry.investigations} investigations · {entry.cases} cases · {new Date(entry.timestamp).toLocaleString()}</span></div>)}</div><p className="mt-2 text-[11px] text-zinc-600">Activity history is process-local and resets when the server restarts.</p></div>}
        </section>
        <section id="sources" className="space-y-4 rounded-2xl border border-zinc-800 bg-zinc-900 p-5"><div><h2 className="font-medium text-white">Threat Feed sources</h2><p className="mt-1 text-sm text-zinc-500">Passive source status. These checks never spend threat-intelligence quota.</p></div><ResourceNotice name="feed source status" {...feedRead} />{feedSources.map((source) => <div key={source.id} className="flex flex-col gap-2 rounded-xl border border-zinc-800 bg-zinc-950 p-3 text-sm sm:flex-row sm:items-center sm:justify-between"><div><p className="text-zinc-200">{source.name}</p><p className="text-xs text-zinc-600">{source.kind} · {source.last_success_at ? `last success ${new Date(source.last_success_at).toLocaleString()}` : "not refreshed yet"}</p></div><span className={`text-xs ${source.last_error_code ? "text-amber-300" : "text-emerald-300"}`}>{source.last_error_code ? source.last_error ?? source.last_error_code : source.enabled ? "Ready" : "Disabled"}</span></div>)}</section>
      </div>
    </main>
  );
}
