import { afterEach, describe, expect, it, vi } from "vitest";
import { checkApifyCredit, collectCti, getCtiHome, reviewCtiPost } from "./api/cti";
import { ApiError } from "./api/client";
import { invalidatePrivateSession } from "./privateSession";
import { briefMetrics, collectionBlock, CTI_PATH, ctiBack, ctiPage, ctiPostId, ctiTime, ctiView, originalPostUrl, safeEvidenceLink, usd } from "./cti";
import { home, post, usage } from "../e2e/fixtures/cti";

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.useRealTimers(); });
describe("CTI presentation and navigation", () => {
  it("validates navigation defaults and blocks external return links", () => {
    expect(ctiView("nope")).toBe("brief"); expect(ctiView("ransomware")).toBe("ransomware");
    for (const value of [null, "-1", "1.2", "Infinity", "999999"]) expect(ctiPage(value)).toBe(1);
    expect(ctiPage("2")).toBe(2);
    expect(ctiPostId("x%3A123")).toBe("x:123"); expect(ctiPostId("x:123")).toBe("x:123");
    expect(ctiPostId("x%253A123")).toBeNull(); expect(ctiPostId("%invalid")).toBeNull();
    expect(ctiBack(`${CTI_PATH}?view=bookmarks`)).toContain("view=bookmarks");
    for (const value of ["//evil.test", "https://evil.test", "/intelligence/monitoring-evil"]) expect(ctiBack(value)).toBe(CTI_PATH);
  });
  it("distinguishes unknown currency from a verified zero", () => {
    expect(usd(null)).toBe("Unknown"); expect(usd(Number.NaN)).toBe("Unknown");
    expect(usd(0)).toBe("$0.00"); expect(usd(1.525)).toBe("$1.525");
    expect(ctiTime("invalid")).toBe("Not yet recorded");
    expect(ctiTime("2026-11-26T23:00:00Z")).toContain("MYT");
  });
  it("derives brief-only metrics without presenting posts as incidents", () => {
    expect(briefMetrics([post(), post({ priority: "medium" }), post({ priority: "critical", cves: ["CVE-2026-2222"] })])).toEqual({ high: 2, cves: 2 });
  });
  it("blocks collection for unknown credit, disabled settings and missing sources", () => {
    expect(collectionBlock(undefined, null)).toBeTruthy();
    expect(collectionBlock(usage({ enabled: false }), 2)).toContain("Enable");
    expect(collectionBlock(usage(), 0)).toContain("source");
    expect(collectionBlock(usage({ status: "budget_paused" }), 2)).toContain("cutoff");
    expect(collectionBlock(usage(), 2)).toBeNull();
  });
  it("constructs original X links from validated identifiers", () => {
    const untrusted = post({ url: "javascript:evil" });
    expect(originalPostUrl(untrusted)).toBe("https://x.com/CISACyber/status/12345678901234567890");
    expect(originalPostUrl(post({ username: "evil/path" }))).toBeNull();
  });
  it.each(["javascript:alert(1)", "http://example.test", "https://u:p@example.test", "https://127.0.0.1", "https://10.0.0.1", "https://localhost", "https://a.onion", "https://example.test:3000"])("rejects unsafe evidence %s", value => expect(safeEvidenceLink(value)).toBeNull());
});
describe("private CTI transport", () => {
  it("uses one private uncached request and never starts collection on a read", async () => {
    const mock = vi.fn().mockResolvedValue(new Response(JSON.stringify(home()))); vi.stubGlobal("fetch", mock);
    await getCtiHome(); expect(mock).toHaveBeenCalledOnce();
    const [url, init] = mock.mock.calls[0] as [string, RequestInit];
    expect(url).toMatch(/\/cti\/home$/); expect(init.cache).toBe("no-store"); expect(init.method).toBe("GET");
  });
  it("accepts only safe nested error codes and respects Retry-After", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: { error_code: "credit_check_cooldown", message: "raw secret" } }), { status: 429, headers: { "Retry-After": "300" } })));
    const error = await checkApifyCredit().catch(error => error) as ApiError;
    expect(error.message).toContain("five minutes"); expect(error.message).not.toContain("raw secret");
    expect(error.retryAt).toBeGreaterThan(Date.now());
  });
  it("never retries an ambiguous chargeable mutation", async () => {
    const mock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "private upstream payload" }), { status: 503 })); vi.stubGlobal("fetch", mock);
    await expect(collectCti(false)).rejects.toThrow("CTI monitoring is unavailable"); expect(mock).toHaveBeenCalledOnce();
  });
  it("does not expose malformed response content", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("private provider payload")));
    await expect(getCtiHome()).rejects.toThrow("The CTI response could not be read");
  });
  it("rejects results received after the private session changes", async () => {
    let resolve!: (value: Response) => void;
    vi.stubGlobal("fetch", vi.fn().mockReturnValue(new Promise<Response>(done => { resolve = done; })));
    const result = getCtiHome(); await Promise.resolve(); invalidatePrivateSession();
    resolve(new Response(JSON.stringify(home())));
    await expect(result).rejects.toMatchObject({ name: "AbortError" });
  });
  it("encodes report identifiers and sends only explicit review content", async () => {
    const mock = vi.fn().mockResolvedValue(new Response(JSON.stringify(post()))); vi.stubGlobal("fetch", mock);
    await reviewCtiPost("x:123", { verification: "reported", priority: "medium", reason: "Checked", evidence: [] });
    const [url, init] = mock.mock.calls[0] as [string, RequestInit]; expect(url).toContain("x%3A123/review");
    expect(JSON.parse(init.body as string)).toMatchObject({ reason: "Checked", verification: "reported" });
  });
});
