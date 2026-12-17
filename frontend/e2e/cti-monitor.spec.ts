import { expect, test, type Page } from "@playwright/test";
import type { CtiPost, CtiSettingsResponse, CtiSource } from "../lib/api/cti";
import { home, post, settings, source, usage } from "./fixtures/cti";
import { mockOwnerSignIn } from "./owner-auth";

const ROOT = "/intelligence/monitoring";
async function fixtures(page: Page, options: { posts?: CtiPost[]; unknownCredit?: boolean; disabledSource?: boolean } = {}) {
  const state = {
    posts: options.posts ?? [post()], sources: [source(options.disabledSource ? { enabled: false, validated_at: null, identity_url: null, activity_url: null } : {})],
    settings: settings(), snapshot: usage(options.unknownCredit ? { allowance_usd: null, account_used_usd: null, used_percent: null, available_usd: null, status: "usage_unavailable" } : {}),
    calls: [] as Array<{ path: string; method: string; body: unknown }>, failReads: false,
  };
  await page.route("**/api/v1/cti/**", async route => {
    const url = new URL(route.request().url()); const path = url.pathname.replace("/api/v1/cti", "");
    const method = route.request().method(); const body: unknown = route.request().postData() ? route.request().postDataJSON() : null;
    state.calls.push({ path, method, body });
    const reply = (json: unknown, status = 200) => route.fulfill({ status, json, headers: { "Cache-Control": "private, no-store" } });
    if (state.failReads && method === "GET" && ["/posts", "/home"].includes(path)) return reply({ detail: "Unavailable" }, 503);
    if (path === "/home") return reply(home(state.posts, state.snapshot));
    if (path === "/sources") return reply(state.sources);
    if (path.startsWith("/sources/")) {
      if (method === "DELETE") { state.sources = []; return reply({ removed: true }); }
      const updated = body as CtiSource; state.sources = [...state.sources.filter(item => item.username !== updated.username), updated]; return reply(updated);
    }
    if (path === "/settings") {
      if (method === "PATCH") { state.settings.settings = { ...state.settings.settings, ...body as Partial<CtiSettingsResponse["settings"]> }; return reply(state.settings.settings); }
      return reply(state.settings);
    }
    if (path === "/runs") return reply([]);
    if (path === "/usage/check") { state.snapshot = usage(); return reply(state.snapshot); }
    if (path === "/refresh" || path === "/pilot") return reply({ status: "started", runs: ["fixture-run"] }, 202);
    if (path === "/posts") {
      const q = (url.searchParams.get("query") ?? "").toLowerCase();
      const filtered = state.posts.filter(item => (!q || (/^cve-\d{4}-\d{4,}$/i.test(q) ? item.cves.includes(q.toUpperCase()) : item.text.toLowerCase().includes(q)))
        && (!url.searchParams.get("category") || item.category === url.searchParams.get("category"))
        && (!url.searchParams.get("priority") || item.priority === url.searchParams.get("priority"))
        && (url.searchParams.get("bookmarked") !== "true" || item.is_bookmarked)
        && (url.searchParams.get("unread") !== "true" || !item.is_read));
      const pageNumber = Number(url.searchParams.get("page") ?? 1);
      return reply({ items: filtered.slice((pageNumber - 1) * 20, pageNumber * 20), total: filtered.length, page: pageNumber, page_size: 20 });
    }
    const id = decodeURIComponent(path.split("/")[2] ?? ""); const item = state.posts.find(item => item.id === id);
    if (item) {
      if (method !== "GET") { Object.assign(item, body); if (path.endsWith("/review")) item.reviewed_at = new Date().toISOString(); return reply(item); }
      return reply({ post: item, related: [] });
    }
    return reply({ detail: "Not found" }, 404);
  });
  await page.route("**/api/v1/workspace/navigation-summary", route => route.fulfill({ json: { investigations: 0, draft_detections: 0, open_cases: 0 } }));
  return state;
}

test("signed-out and non-owner visitors never load CTI data", async ({ page }) => {
  const state = await fixtures(page);
  await page.goto(ROOT); await expect(page.getByText("Sign in to access your private workspace.")).toBeVisible();
  expect(state.calls).toHaveLength(0);
  await mockOwnerSignIn(page, "00000000-0000-4000-8000-000000000002");
  await page.route("**/api/v1/auth/me", route => route.fulfill({ status: 403, json: {} }));
  await page.goto("/settings/cti"); await expect(page.getByText("This workspace is restricted to its owner.")).toBeVisible();
  expect(state.calls).toHaveLength(0);
});

for (const appearance of ["classic", "daybreak"]) test(appearance + " monitor is passive, bookmarks persist, and filters preserve the URL", async ({ page }) => {
  await page.addInitScript(value => localStorage.setItem("threatlens:appearance:v1", value), appearance);
  await mockOwnerSignIn(page); const state = await fixtures(page);
  await page.goto(ROOT); await expect(page.getByRole("heading", { name: "CTI Monitor", exact: true })).toBeVisible();
  await expect(page.getByText(state.posts[0].text, { exact: true })).toBeVisible();
  if (process.env.CTI_UI_REVIEW_DIR) await page.screenshot({ path: `${process.env.CTI_UI_REVIEW_DIR}/cti-ui-desktop.png`, fullPage: true, animations: "disabled" });
  expect(state.calls.every(call => call.method === "GET")).toBe(true);
  await page.getByRole("button", { name: "Bookmark", exact: true }).click();
  await expect(page.getByRole("button", { name: "Bookmarked", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Bookmarks", exact: true }).click();
  await expect(page).toHaveURL(/view=bookmarks/); await expect(page.getByText("1 matching reports", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "All Intelligence", exact: true }).click();
  await page.getByLabel("Search saved CTI reports").fill("CVE-2026-1234"); await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page).toHaveURL(/q=CVE-2026-1234/);
  if (appearance === "daybreak") await page.locator(".cti-filter-panel > summary").click();
  await page.getByLabel("Priority", { exact: true }).selectOption("high");
  await expect(page).toHaveURL(/priority=high/); await page.reload();
  await expect(page.getByLabel("Search saved CTI reports")).toHaveValue("CVE-2026-1234");
  await page.getByRole("link", { name: "View details", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Report from @CISACyber" })).toBeVisible();
  await page.getByRole("link", { name: "Back to CTI reports" }).click(); await expect(page).toHaveURL(/priority=high/);
  expect(state.calls.filter(call => ["/refresh", "/pilot", "/usage/check"].includes(call.path))).toHaveLength(0);
});

test("review requires evidence and untrusted post text is never executed", async ({ page }) => {
  await mockOwnerSignIn(page); const state = await fixtures(page, { posts: [post({ text: "Reported data breach <script>window.ctiInjected=true</script> CVE-2026-1234" })] });
  await page.goto(`${ROOT}/posts/${encodeURIComponent(state.posts[0].id)}`);
  await expect(page.getByText(state.posts[0].text, { exact: true })).toBeVisible();
  expect(await page.evaluate(() => "ctiInjected" in window)).toBe(false);
  await page.getByText("Review evidence", { exact: true }).click();
  await page.getByRole("combobox", { name: "Verification", exact: true }).selectOption("officially_confirmed");
  await page.getByRole("combobox", { name: "Priority", exact: true }).selectOption("critical");
  await page.getByLabel("Review reason").fill("Reviewed the official advisory.");
  await page.getByRole("button", { name: "Save review", exact: true }).click();
  await expect(page.getByText("Elevated verification needs evidence.", { exact: false })).toBeVisible();
  expect(state.calls.some(call => call.path.endsWith("/review"))).toBe(false);
  await page.getByRole("button", { name: "Add evidence" }).click();
  await page.getByLabel("Source URL", { exact: true }).fill("https://example.test/advisory");
  await page.getByLabel("Evidence note").fill("Official advisory confirms the incident.");
  await page.getByRole("button", { name: "Save review", exact: true }).click();
  await expect(page.getByText("Evidence review saved.", { exact: true })).toBeVisible();
  expect(state.calls.filter(call => call.path.endsWith("/review"))).toHaveLength(1);
  const context = page.getByRole("link", { name: "CVE-2026-1234: vulnerability context" });
  await expect(context).toHaveAttribute("href", /tab=vulnerabilities&query=CVE-2026-1234/);
});

test("source validation and settings are explicit and frequency does not multiply limits", async ({ page }) => {
  await mockOwnerSignIn(page); const state = await fixtures(page, { disabledSource: true }); state.settings.settings.enabled = false;
  await page.goto("/settings/cti"); await expect(page.getByRole("heading", { name: "Monitoring settings", exact: true })).toBeVisible();
  if (process.env.CTI_UI_REVIEW_DIR) await page.screenshot({ path: `${process.env.CTI_UI_REVIEW_DIR}/cti-ui-settings.png`, fullPage: true, animations: "disabled" });
  expect(state.calls.every(call => call.method === "GET")).toBe(true);
  await page.getByText("Vulnerabilities · 1 sources", { exact: true }).click();
  await page.getByRole("button", { name: "Edit @CISACyber" }).click();
  await page.getByLabel("Enable this source", { exact: true }).check(); await page.getByRole("button", { name: "Save source", exact: true }).click();
  await expect(page.getByText("Enabling requires an identity link", { exact: false })).toBeVisible();
  await page.getByLabel("Authoritative identity URL").fill("https://example.test/official");
  await page.getByLabel("Recent original X post URL").fill("https://x.com/CISACyber/status/1234");
  await page.getByLabel("I verified this account’s identity", { exact: false }).check();
  await page.getByRole("button", { name: "Save source", exact: true }).click();
  await expect(page.getByText("Source configuration saved. No collection was started.", { exact: true })).toBeVisible();
  await page.getByRole("switch", { name: "Automatic monitoring" }).click();
  await page.getByLabel("Collection interval").selectOption("6");
  await page.getByRole("button", { name: "Save monitoring settings" }).click();
  await expect(page.getByText("Monitoring settings saved. No collection was started.", { exact: true })).toBeVisible();
  expect(state.settings.settings).toMatchObject({ enabled: true, interval_hours: 6, daily_limit: 60, monthly_limit: 1860 });
  expect(state.calls.some(call => ["/refresh", "/pilot"].includes(call.path))).toBe(false);
  await page.getByRole("button", { name: "Review pilot request" }).click();
  await expect(page.getByRole("alertdialog", { name: "Approve a live Apify pilot?" })).toBeVisible();
  await page.getByRole("button", { name: "Cancel pilot" }).click();
  expect(state.calls.some(call => call.path === "/pilot")).toBe(false);
});

test("unknown credit is not drawn as zero and credit checks never launch collection", async ({ page }) => {
  await mockOwnerSignIn(page); const state = await fixtures(page, { unknownCredit: true });
  await page.goto(ROOT); await expect(page.getByText("Usage unknown", { exact: true })).toBeVisible();
  await expect(page.getByRole("progressbar", { name: "Apify free allowance used" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Refresh reports", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Check credit usage" }).click();
  await expect(page.getByRole("progressbar", { name: "Apify free allowance used" })).toHaveAttribute("aria-valuenow", "64");
  await expect(page.getByRole("button", { name: "Check credit usage" })).toBeDisabled();
  expect(state.calls.filter(call => call.path === "/usage/check")).toHaveLength(1);
  expect(state.calls.some(call => call.path === "/refresh")).toBe(false);
});

test("collection confirmation starts exactly one request and retains reports", async ({ page }) => {
  await mockOwnerSignIn(page); const state = await fixtures(page); await page.goto(ROOT);
  await expect(page.getByRole("button", { name: "Refresh reports", exact: true })).toBeEnabled();
  await page.getByRole("button", { name: "Refresh reports", exact: true }).click();
  expect(state.calls.some(call => call.path === "/refresh")).toBe(false);
  await page.getByRole("button", { name: "Confirm collection", exact: true }).click();
  await expect(page.getByText("Collection started.", { exact: false }).first()).toBeVisible();
  expect(state.calls.filter(call => call.path === "/refresh")).toHaveLength(1);
  await expect(page.getByText(state.posts[0].text, { exact: true })).toBeVisible();
});

test("failed reads retain previous rows and explicit retries recover", async ({ page }) => {
  await mockOwnerSignIn(page); const state = await fixtures(page); await page.goto(`${ROOT}?view=all`);
  await expect(page.getByText("1 matching reports", { exact: true })).toBeVisible(); state.failReads = true;
  await page.getByRole("button", { name: "Reload saved reports" }).click();
  await expect(page.getByText("Previous saved data is still displayed.").first()).toBeVisible();
  await expect(page.getByText(state.posts[0].text, { exact: true })).toBeVisible(); state.failReads = false;
  await page.getByRole("button", { name: "Retry saved-data read" }).last().click();
  await expect(page.getByText("1 matching reports", { exact: true })).toBeVisible();
});

test("archive pagination and mobile layout remain usable", async ({ page }) => {
  await mockOwnerSignIn(page); const state = await fixtures(page, { posts: Array.from({ length: 21 }, (_, index) => post({ id: `x:${1000 + index}`, external_post_id: String(1000 + index), text: `Fixture vulnerability report ${index + 1} CVE-2026-1234` })) });
  await page.setViewportSize({ width: 390, height: 844 }); await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(`${ROOT}?view=all`); await expect(page.getByText("Page 1 of 2")).toBeVisible();
  await page.getByRole("button", { name: "Next", exact: true }).click();
  await expect(page).toHaveURL(/page=2/); await expect(page.getByText(state.posts[20].text, { exact: true })).toBeVisible();
  if (process.env.CTI_UI_REVIEW_DIR) { await page.evaluate(() => window.scrollTo(0, 0)); await page.screenshot({ path: `${process.env.CTI_UI_REVIEW_DIR}/cti-ui-mobile.png`, fullPage: true, animations: "disabled" }); }
  expect(await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)).toBe(false);
  await page.getByRole("button", { name: "Previous", exact: true }).focus(); await expect(page.getByRole("button", { name: "Previous", exact: true })).toBeFocused();
});

test("sign-out hides pending CTI data and rejects its late response", async ({ page }) => {
  await mockOwnerSignIn(page); await fixtures(page);
  let finish!: () => void; const pending = new Promise<void>(resolve => { finish = resolve; });
  await page.route("**/api/v1/cti/home", async route => { await pending; await route.fulfill({ json: home() }).catch(() => undefined); });
  await page.goto(ROOT); await expect(page.getByRole("button", { name: "Sign out", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Sign out", exact: true }).click(); await expect(page).toHaveURL("http://localhost:31987/"); finish();
  await expect(page.getByText(post().text, { exact: true })).toHaveCount(0);
  const retained = await page.evaluate(() => Object.keys(localStorage).filter(key => key.toLowerCase().includes("cti"))); expect(retained).toEqual([]);
});
