import type { ApifyUsage, CtiHome, CtiPost, CtiSettingsResponse, CtiSource } from "../../lib/api/cti";

export function post(overrides: Partial<CtiPost> = {}): CtiPost {
  const now = new Date().toISOString();
  return { id: "x:12345678901234567890", external_post_id: "12345678901234567890", username: "CISACyber", display_name: "Fixture source", text: "Source reports active exploitation of CVE-2026-1234. A patch is available.", url: "https://x.com/CISACyber/status/12345678901234567890", published_at: now, collected_at: now, category: "vulnerabilities", secondary_categories: [], cves: ["CVE-2026-1234"], malaysia_related: false, regional_evidence: null, priority: "high", confidence: "medium", verification: "reported", priority_reason: "The source explicitly reports exploitation.", relevance_score: 20, evidence: [], reviewed_at: null, reviewed_by: null, is_read: false, is_bookmarked: false, ...overrides };
}
export function usage(overrides: Partial<ApifyUsage> = {}): ApifyUsage {
  const now = new Date().toISOString();
  return { configured: true, enabled: true, status: "ready", plan: "FREE", allowance_usd: 5, account_used_usd: 3.2, threatlens_used_usd: .12, reserved_usd: .025, safety_reserve_usd: .25, remaining_usd: 1.8, available_usd: 1.525, used_percent: 64, cycle_start: now, cycle_end: now, checked_at: now, last_success_at: now, next_due_at: now, error_code: null, ...overrides };
}
export function home(posts: CtiPost[] = [post()], snapshot = usage()): CtiHome {
  return { brief: posts.slice(0, 20), counts: { vulnerabilities: posts.filter(p => p.category === "vulnerabilities").length, breaches: posts.filter(p => p.category === "breaches").length, ransomware: posts.filter(p => p.category === "ransomware").length }, cves_in_brief_candidates: [...new Set(posts.flatMap(p => p.cves))], usage: snapshot, generated_at: new Date().toISOString() };
}
export function source(overrides: Partial<CtiSource> = {}): CtiSource {
  return { username: "CISACyber", category: "vulnerabilities", enabled: true, validated_at: new Date().toISOString(), removed: false, identity_url: "https://example.test/about", activity_url: "https://x.com/CISACyber/status/1234", note: "Fixture reviewed source", last_success_at: null, last_outcome: null, ...overrides };
}
export function settings(): CtiSettingsResponse { return { configured: true, deployment_enabled: true, timezone: "Asia/Kuala_Lumpur", settings: { enabled: true, interval_hours: 24, daily_limit: 60, monthly_limit: 1860, brief_limit: 20, malaysia_only: false, keywords: [] } }; }
