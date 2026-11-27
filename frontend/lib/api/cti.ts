import { authorizedFetch, ApiError } from "./client";
import { privateGeneration } from "../privateSession";

export type CtiCategory = "vulnerabilities" | "breaches" | "ransomware";
export type CtiVerification = "unverified" | "reported" | "corroborated" | "officially_confirmed";
export type CtiPriority = "critical" | "high" | "medium" | "low";
export interface CtiEvidence { url: string; note: string }
export interface CtiPost {
  id: string; external_post_id: string; username: string; display_name: string;
  text: string; url: string; published_at: string; collected_at: string;
  category: CtiCategory; secondary_categories: CtiCategory[]; cves: string[];
  malaysia_related: boolean; regional_evidence: string | null;
  priority: CtiPriority; confidence: string; verification: CtiVerification;
  priority_reason: string; relevance_score: number; evidence: CtiEvidence[];
  reviewed_at: string | null; reviewed_by: string | null;
  is_read: boolean; is_bookmarked: boolean;
}
export interface ApifyUsage {
  configured: boolean; enabled: boolean; status: string; plan: string;
  allowance_usd: number | null; account_used_usd: number | null;
  threatlens_used_usd: number; reserved_usd: number; safety_reserve_usd: number;
  remaining_usd: number | null; available_usd: number | null; used_percent: number | null;
  cycle_start: string | null; cycle_end: string | null; checked_at: string | null;
  last_success_at: string | null; next_due_at: string | null; error_code: string | null;
}
export interface CtiHome {
  brief: CtiPost[]; counts: Record<CtiCategory, number>; cves_in_brief_candidates: string[];
  usage: ApifyUsage; generated_at: string;
}
export interface CtiPostPage { items: CtiPost[]; total: number; page: number; page_size: number }
export interface CtiPostDetail { post: CtiPost; related: Array<{ reason: string; cve: string; href: string }> }
export interface CtiSource {
  username: string; category: CtiCategory; enabled: boolean; validated_at: string | null;
  removed: boolean; identity_url: string | null; activity_url: string | null; note: string;
  last_success_at: string | null; last_outcome: string | null;
}
export interface CtiSettings {
  enabled: boolean; interval_hours: 6 | 12 | 24; daily_limit: number;
  monthly_limit: number; brief_limit: number; malaysia_only: boolean; keywords: string[];
}
export interface CtiSettingsResponse {
  settings: CtiSettings; configured: boolean; deployment_enabled: boolean; timezone: string;
}
export interface CtiRun {
  id: string; batch_id: string; category: CtiCategory; usernames: string[];
  status: string; provider_run_id: string | null; provider_build: string | null;
  started_at: string; completed_at: string | null; requested: number;
  collected: number; inserted: number; filtered: number; duplicates: number;
  partial: boolean; reserved_micros: number; reported_micros: number | null;
  observed_usernames: string[]; error_code: string | null;
}
export interface CtiOperation { status: string; runs?: string[]; runs_checked?: number; pending?: number }
export interface CtiReview {
  verification: CtiVerification; priority: CtiPriority; reason: string; evidence: CtiEvidence[];
}

const SAFE_ERRORS: Record<string, string> = {
  cti_migration_required: "CTI setup is incomplete. Apply the CTI database migration in Supabase, then reload this page.",
  credit_check_cooldown: "Credit was checked recently. Wait five minutes before checking again.",
  free_plan_required: "Collection requires an Apify Free plan. Paid plans are not permitted.",
  invalid_usage: "Apify credit usage could not be verified. Collection is paused.",
  usage_unavailable: "Credit usage is unavailable. Collection remains paused.",
  cycle_mismatch: "Apify billing-cycle data could not be verified. Collection is paused.",
  not_configured: "The server-side Apify credential is not configured.",
  webhook_not_configured: "Completion callbacks need to be configured before collection.",
  timeout: "The request timed out. Check collection history before requesting another run.",
  rate_limited: "Apify is rate-limiting requests. Wait before trying again.",
  unauthorized: "Apify rejected the server credential. Check its permissions in settings.",
  upstream_error: "Apify is temporarily unavailable. Saved reports are unchanged.",
  invalid_response: "The provider response could not be verified. Saved reports are unchanged.",
  run_mismatch: "This upstream run does not match the saved collection request.",
};

function object(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}

export async function ctiRequest<T>(path: string, method = "GET", body?: unknown, signal?: AbortSignal): Promise<T> {
  const generation = privateGeneration();
  const controller = new AbortController();
  const abort = () => controller.abort();
  signal?.addEventListener("abort", abort, { once: true });
  if (signal?.aborted) controller.abort();
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, method === "GET" ? 20_000 : 250_000);
  try {
    const response = await authorizedFetch(`/cti${path}`, {
      method, cache: "no-store", signal: controller.signal,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data: unknown;
    try { data = await response.json(); }
    catch (cause) {
      if (controller.signal.aborted) throw cause;
      throw new ApiError("The CTI response could not be read. Saved data is unchanged.");
    }
    if (generation !== privateGeneration() || signal?.aborted) throw new DOMException("Session changed", "AbortError");
    if (!response.ok) {
      const root = object(data);
      const detail = object(root?.detail) ?? root;
      const code = typeof detail?.error_code === "string" && detail.error_code in SAFE_ERRORS ? detail.error_code : undefined;
      const retry = response.headers.get("Retry-After");
      throw new ApiError(code ? SAFE_ERRORS[code] : response.status === 401 ? "Please sign in again."
        : response.status === 403 ? "This workspace is owner-only."
        : response.status === 404 ? "This report is no longer available."
        : response.status === 422 ? "Check the form values and required source evidence."
        : response.status === 409 ? "The change is not allowed. Check the bookmark or source limit."
        : "CTI monitoring is unavailable. Check setup and try again.", response.status, {
        errorCode: code, retryable: response.status === 429 || response.status >= 500,
        retryAt: retry && /^\d+$/.test(retry) ? Date.now() + Number(retry) * 1000 : undefined,
      });
    }
    return data as T;
  } catch (error) {
    if (timedOut && !signal?.aborted) throw new ApiError(SAFE_ERRORS.timeout, 408, { errorCode: "timeout" });
    throw error;
  } finally { clearTimeout(timer); signal?.removeEventListener("abort", abort); }
}

export const getCtiHome = (signal?: AbortSignal) => ctiRequest<CtiHome>("/home", "GET", undefined, signal);
export const getCtiPosts = (query: string, signal?: AbortSignal) => ctiRequest<CtiPostPage>(`/posts?${query}`, "GET", undefined, signal);
export const getCtiPost = (id: string, signal?: AbortSignal) => ctiRequest<CtiPostDetail>(`/posts/${encodeURIComponent(id)}`, "GET", undefined, signal);
export const getCtiSources = (signal?: AbortSignal) => ctiRequest<CtiSource[]>("/sources", "GET", undefined, signal);
export const getCtiSettings = (signal?: AbortSignal) => ctiRequest<CtiSettingsResponse>("/settings", "GET", undefined, signal);
export const getCtiRuns = (signal?: AbortSignal) => ctiRequest<CtiRun[]>("/runs", "GET", undefined, signal);
export const saveCtiSettings = (value: Partial<CtiSettings>, signal?: AbortSignal) => ctiRequest<CtiSettings>("/settings", "PATCH", value, signal);
export const saveCtiSource = (value: CtiSource, signal?: AbortSignal) => ctiRequest<CtiSource>(`/sources/${encodeURIComponent(value.username)}`, "PUT", value, signal);
export const deleteCtiSource = (username: string, signal?: AbortSignal) => ctiRequest<{ removed: boolean }>(`/sources/${encodeURIComponent(username)}`, "DELETE", undefined, signal);
export const updateCtiPost = (id: string, value: { is_read?: boolean; is_bookmarked?: boolean }, signal?: AbortSignal) => ctiRequest<CtiPost>(`/posts/${encodeURIComponent(id)}/state`, "PATCH", value, signal);
export const reviewCtiPost = (id: string, value: CtiReview, signal?: AbortSignal) => ctiRequest<CtiPost>(`/posts/${encodeURIComponent(id)}/review`, "POST", value, signal);
export const checkApifyCredit = (signal?: AbortSignal) => ctiRequest<ApifyUsage>("/usage/check", "POST", undefined, signal);
export const collectCti = (pilot: boolean, signal?: AbortSignal) => ctiRequest<CtiOperation>(pilot ? "/pilot" : "/refresh", "POST", undefined, signal);
export const reconcileCtiRun = (id: string, providerId: string, signal?: AbortSignal) => ctiRequest<CtiOperation>(`/runs/${encodeURIComponent(id)}/reconcile`, "POST", { provider_run_id: providerId }, signal);
