import type { ApifyUsage, CtiCategory, CtiPost, CtiPriority, CtiVerification } from "./api/cti";

export const CTI_PATH = "/intelligence/monitoring";
export const CATEGORIES: Record<CtiCategory, string> = { vulnerabilities: "Vulnerabilities", breaches: "Breach reporting", ransomware: "Ransomware" };
export const VERIFICATION: Record<CtiVerification, string> = { unverified: "Unverified claim", reported: "Reported by source", corroborated: "Corroborated", officially_confirmed: "Officially confirmed" };
export const PRIORITIES: CtiPriority[] = ["critical", "high", "medium", "low"];
export const CTI_VIEWS = ["brief", "all", "vulnerabilities", "breaches", "ransomware", "bookmarks"] as const;
export type CtiView = typeof CTI_VIEWS[number];
export function ctiView(value: string | null): CtiView { return CTI_VIEWS.find(view => view === value) ?? "brief"; }
export function ctiPage(value: string | null) { const n = Number(value); return Number.isInteger(n) && n >= 1 && n <= 10000 ? n : 1; }
export function usd(value: number | null | undefined) { return value === null || value === undefined || !Number.isFinite(value) ? "Unknown" : new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 6 }).format(value); }
export function ctiTime(value: string | null | undefined) {
  if (!value || !Number.isFinite(Date.parse(value))) return "Not yet recorded";
  return new Date(value).toLocaleString("en-MY", { timeZone: "Asia/Kuala_Lumpur", dateStyle: "medium", timeStyle: "short" }) + " MYT";
}
export function safeEvidenceLink(value: string): string | null {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || (url.port && url.port !== "443")
      || /^(localhost(?:\.|$)|127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)/i.test(url.hostname)
      || url.hostname.includes(":") || url.hostname.endsWith(".onion")) return null;
    return url.href;
  } catch { return null; }
}
export function originalPostUrl(post: Pick<CtiPost, "username" | "external_post_id">) {
  return /^[A-Za-z0-9_]{1,15}$/.test(post.username) && /^\d{1,30}$/.test(post.external_post_id)
    ? `https://x.com/${post.username}/status/${post.external_post_id}` : null;
}
export function ctiBack(value: string | null) {
  return value === CTI_PATH || value?.startsWith(`${CTI_PATH}?`) ? value : CTI_PATH;
}
export function ctiPostId(value: string): string | null {
  try { const id = decodeURIComponent(value); return /^x:\d{1,30}$/.test(id) ? id : null; }
  catch { return null; }
}
export function usageLabel(status: string) {
  const labels: Record<string, string> = { disabled: "Monitoring disabled", ready: "Ready", collecting: "Collection in progress", not_configured: "Setup required", budget_paused: "Credit cutoff reached", usage_unavailable: "Usage unavailable", sources_unavailable: "Source validation needed", result_limit_reached: "Result limit reached", prior_launch_unknown: "Previous launch needs reconciliation" };
  return labels[status] ?? "Collection paused";
}
export function collectionBlock(usage: ApifyUsage | undefined, sourceCount: number | null): string | null {
  if (!usage) return "Load monitoring status first.";
  if (!usage.configured) return "Configure the server-side Apify credential first.";
  if (!usage.enabled) return "Enable monitoring after completing setup and source validation.";
  if (sourceCount === 0) return "Validate and enable at least one source first.";
  if (sourceCount === null) return "Source status must be available before collection.";
  if (usage.status !== "ready") return usageLabel(usage.status);
  return null;
}
export function briefMetrics(posts: CtiPost[]) {
  return { high: posts.filter(post => post.priority === "critical" || post.priority === "high").length,
    cves: new Set(posts.flatMap(post => post.cves)).size };
}
