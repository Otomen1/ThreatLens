import { expect, test, type Page } from "@playwright/test";
import { mockOwnerAccess, mockOwnerSignIn } from "./owner-auth";

import { home, post, settings, source } from "./fixtures/cti";

const id = "11111111-1111-4111-8111-111111111111";
function snapshot(value = "example.test") {
  const aggregate = { entity_type: "domain", entity_value: value, providers: [], evidence: [], relationships: [], references: [], tags: [], metadata: {}, agreement: { malicious: 0, suspicious: 0, benign: 0, unknown: 0, no_data: 0, failures: 0, conflicted: false } };
  const confidence = { score: 54, band: "moderate", contested: false, factors: [] };
  return { investigation_id: `inv-${value}`, entity: { type: "domain", value, normalized_value: value, confidence: 100, validation: "valid", possible_matches: [], routing: { providers: [] } }, threat_intelligence: aggregate, knowledge: aggregate, investigation_summary: { entity_type: "domain", entity_value: value, posture: 3, overall_confidence: confidence, categories: [], findings: [{ id: "f1", title: `Reported malicious infrastructure: ${value}`, categories: [], subject_type: "domain", subject_value: value, severity: 3, confidence, priority: 120, evidence: [], relationships: [], sources: [], rationale: "Fixture", rule_ids: [], recommendations: [] }], recommendations: [], engine_version: "1", generated_at: "2026-01-01T00:00:00Z" }, exposure: null, correlation: null, identity: null };
}
const pkg = { id: "pkg_fixture", metadata: { engine_version: "1", source_engine_version: "1", entity_type: "domain", entity_value: "example.test", generated_at: "2026-01-01T00:00:00Z", source_finding_count: 1, source_posture: 3 }, artifacts: [{ id: "det_fixture", language: "sigma", target: { language: "sigma", platform: "generic", product: null }, title: "Malicious domain: example.test", description: "Fixture", content: "title: Fixture\nlogsource: {category: dns}\ndetection: {selection: {query: example.test}, condition: selection}", severity: 3, category: "dns", capabilities: ["ioc_match"], source_finding_ids: ["f1"], references: [], validation: { status: "valid", validator: "threatlens.structural", level: "structural", messages: [] }, review_status: "draft", review_note: "", reviewed_at: null, reviewed_by: null, rule_id: "rule_fixture", metadata: { mapping_profile: "generic", mapping_version: "1" } }], languages: ["sigma"], references: [], source_finding_ids: ["f1"], generation_issues: [] };

async function signIn(page: Page) {
  const user = { id, aud: "authenticated", role: "authenticated", email: "test@example.test", app_metadata: {}, user_metadata: {}, created_at: new Date().toISOString() };
  const session = { access_token: "mock-access-token", refresh_token: "mock-refresh-token", expires_in: 3600, expires_at: Math.floor(Date.now() / 1000) + 3600, token_type: "bearer", user };
  await page.context().addCookies([{ name: "sb-127-auth-token", value: `base64-${Buffer.from(JSON.stringify(session)).toString("base64url")}`, url: "http://localhost:31987" }]);
  await page.route("http://127.0.0.1:54321/auth/v1/**", (route) => route.fulfill({ json: user }));
  await mockOwnerAccess(page, user.id);
}
test.beforeEach(async ({ page }) => {
  await page.route("**/api/v1/**", (route) => route.fulfill({ json: { status: "ok" } }));
  await page.route("**/api/v1/backup/history", (route) => route.fulfill({ json: { entries: [] } }));
  await page.route("**/api/v1/threat-feed/sources", (route) => route.fulfill({ json: [] }));
  await page.route("**/api/v1/threat-feed/home?*", (route) => route.fulfill({ json: { sections: { global: { items: [], total: 0 }, malaysia: { items: [], total: 0 }, southeast_asia: { items: [], total: 0 } } } }));
  await page.route("**/api/v1/workspace/start-summary", (route) => route.fulfill({ json: { recent: [], investigations: 0, draft_detections: 0, open_cases: 0, provider_issues: [], availability: { workspace: true, cases: true, providers: true } } }));
  await page.route("**/api/v1/investigate/batch/preview", (route) => { const value = route.request().postDataJSON().query; return route.fulfill({ json: { entities: [snapshot(value).entity], supported: 1, duplicates: 0, invalid: 0, estimated_ti_requests: 1, requires_confirmation: false } }); });
  await page.route("**/api/v1/investigate", (route) => route.fulfill({ json: snapshot(route.request().postDataJSON().query) }));
});
async function search(page: Page, value = "example.test") { await page.getByLabel("Search one or more IOCs").fill(value); await page.getByRole("button", { name: "Search", exact: true }).click(); }

test("search animation stops on completion and cancellation, preserving previous results", async ({ page }) => {
  await mockOwnerSignIn(page);
  let finish!: () => void;
  let pending = new Promise<void>((resolve) => { finish = resolve; });
  await page.route("**/api/v1/investigate", async (route) => { await pending; await route.fulfill({ json: snapshot() }).catch(() => undefined); });
  await page.goto("/");
  await search(page);
  const progress = page.getByRole("region", { name: "Investigation progress" });
  await expect(progress.locator(".search-loading-lens")).toBeVisible();
  await expect(progress.getByRole("status")).toHaveText("Investigating…");
  if (process.env.THREATLENS_VISUAL_CHECK === "1") await page.screenshot({ path: "test-results/search-loading-desktop.png" });
  finish();
  await expect(page.getByRole("region", { name: "Result overview" })).toBeVisible();
  await expect(progress).toHaveCount(0);
  pending = new Promise<void>((resolve) => { finish = resolve; });
  await search(page, "other.test");
  await expect(progress.locator(".search-loading-lens")).toBeVisible();
  await expect(page.getByRole("region", { name: "Result overview" })).toContainText("example.test");
  await progress.getByRole("button", { name: "Cancel investigation" }).click();
  await expect(progress).toHaveCount(0);
  finish();
  await expect(page.getByRole("region", { name: "Result overview" })).toContainText("example.test");
});

for (const appearance of ["classic", "daybreak"]) test(appearance + " save, generate, failed rule save, retry, review and export without regenerating", async ({ page }) => {
  await signIn(page);
  let generations = 0; let creates = 0; let updates = 0;
  let record: Record<string, unknown> = { id, title: "Domain: example.test", status: "open", tags: [], metadata: {}, investigation_type: "domain", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", detection_package: null, investigation_summary: snapshot().investigation_summary, investigation_snapshot: snapshot(), correlation_summary: null };
  await page.route("**/api/v1/detections", (route) => { generations++; return route.fulfill({ json: pkg }); });
  await page.route("**/api/v1/workspace", (route) => { if (route.request().method() === "POST") { creates++; record = { ...record, ...route.request().postDataJSON() }; return route.fulfill({ json: record }); } return route.fulfill({ json: { investigations: [record], total: 1 } }); });
  await page.route(`**/api/v1/workspace/${id}`, (route) => { if (route.request().method() === "PUT") { updates++; if (updates === 1) return route.fulfill({ status: 503, json: {} }); record = { ...record, ...route.request().postDataJSON() }; } return route.fulfill({ json: record }); });
  const errors: string[] = []; page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("/");
  if (appearance === "daybreak") {
    await page.getByLabel("Appearance", { exact: true }).selectOption("daybreak");
    await page.getByLabel("Search one or more IOCs").fill("example.test");
    await page.getByRole("button", { name: "Check", exact: true }).click();
    await expect(page.getByText("What we found", { exact: true })).toBeVisible();
    if (process.env.THREATLENS_VISUAL_CHECK) await page.screenshot({ path: "test-results/day-result.png" });
  } else await search(page);
  const workflow = page.getByRole("region", { name: "Investigation workflow" });
  await workflow.getByRole("button", { name: "Save to Workspace" }).click();
  await expect(workflow.getByRole("link", { name: /View in Workspace/ })).toBeVisible();
  await workflow.getByRole("button", { name: "Generate detections" }).click();
  await workflow.getByRole("button", { name: "Save rules to this investigation" }).click();
  await expect(workflow.getByRole("alert")).toContainText("generated package remains available");
  await workflow.getByRole("button", { name: "Save rules to this investigation" }).click();
  await expect(workflow.getByRole("link", { name: "Review rules" })).toBeVisible();
  if (appearance === "daybreak") {
    for (const name of ["midnight-slate", "classic", "daybreak"]) {
      await page.getByLabel("Appearance", { exact: true }).selectOption(name);
      await expect(workflow.getByRole("link", { name: "Review rules" })).toBeVisible();
    }
  }
  expect(generations).toBe(1); expect(creates).toBe(1);
  const packageDownload = page.waitForEvent("download"); await workflow.getByRole("button", { name: "Export rules" }).click(); expect((await packageDownload).suggestedFilename()).toBe("threatlens-detection-package.json");
  await workflow.getByRole("link", { name: "Review rules" }).click();
  await expect(page).toHaveURL(new RegExp(`investigation=${id}`));
  await page.getByText("Malicious domain: example.test", { exact: true }).first().click();
  await page.getByText("Malicious domain: example.test", { exact: true }).nth(1).click();
  await page.getByRole("button", { name: "Mark reviewed" }).click();
  await expect(page.getByText("generic v1 · structural · reviewed")).toBeVisible();
  const download = page.waitForEvent("download"); await page.getByRole("button", { name: "Download", exact: true }).click(); expect((await download).suggestedFilename()).toMatch(/\.yml$/);
  expect(errors).toEqual([]);
});

test("failed refresh and cancelled later search preserve the previous entity", async ({ page }) => {
  await mockOwnerSignIn(page);
  await page.goto("/"); await search(page);
  await expect(page.getByRole("region", { name: "Result overview" })).toContainText("example.test");
  await page.route("**/api/v1/investigate", (route) => route.fulfill({ status: 503, json: { error_code: "upstream_error", retryable: true, error: "secret payload" } }));
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.getByText("Previous result: example.test.", { exact: false })).toBeVisible();
  await expect(page.getByRole("region", { name: "Result overview" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(page.getByText("secret payload")).toHaveCount(0);
  await page.route("**/api/v1/investigate", async (route) => { await new Promise((resolve) => setTimeout(resolve, 800)); await route.fulfill({ json: snapshot("late.test") }).catch(() => undefined); });
  await search(page, "late.test"); await page.getByRole("button", { name: "Cancel investigation", exact: true }).click();
  await expect(page.getByRole("region", { name: "Result overview" })).toContainText("example.test");
  await page.waitForTimeout(1000);
  await expect(page.getByRole("region", { name: "Result overview" })).not.toContainText("late.test");
});

test("signed-out start screen has no private requests; URL overrides preferences", async ({ page }) => {
  let privateCalls = 0;
  await page.route("**/api/v1/workspace/start-summary", (route) => { privateCalls++; return route.abort(); });
  await page.addInitScript(() => localStorage.setItem("threatlens.experience.v1", JSON.stringify({ version: 1, value: { scanMode: "fast", view: "card", pageSize: 50, formats: ["yara"] } })));
  await page.goto("/?scan_mode=full");
  await expect(page.getByRole("region", { name: "Start here" })).toContainText("Sign in");
  await expect(page.getByLabel("Scan mode")).toHaveValue("full"); expect(privateCalls).toBe(0);
  await mockOwnerSignIn(page);
  await page.goto("/detections?view=compact&page_size=10&language=sigma");
  await expect(page.getByLabel("Rule view")).toHaveValue("compact"); await expect(page.getByLabel("Rules per page")).toHaveValue("10");
});

test("settings reset does not clear bookmarks or identity history", async ({ page }) => {
  await mockOwnerSignIn(page);
  await page.addInitScript(() => { localStorage.setItem("unrelated-history", "keep"); localStorage.setItem("threatlens.experience.v1", JSON.stringify({ version: 1, value: { scanMode: "full", view: "card" } })); });
  await page.goto("/settings"); await page.getByRole("button", { name: "Reset Preferences" }).click();
  await expect(page.getByLabel("Default scan")).toHaveValue("standard");
  expect(await page.evaluate(() => localStorage.getItem("unrelated-history"))).toBe("keep");
});

test("private start metadata clears on sign-out and is not browser-persisted", async ({ page }) => {
  await signIn(page);
  await page.route("**/api/v1/workspace/start-summary", (route) => route.fulfill({ json: { recent: [{ id, title: "Private recent investigation", status: "open", updated_at: "2026-01-01T00:00:00Z" }], investigations: 1, draft_detections: 2, open_cases: 3, provider_issues: [{ provider: "otx", code: "rate_limited" }], availability: { workspace: true, cases: true, providers: true } } }));
  await page.goto("/");
  await expect(page.getByRole("link", { name: "Continue: Private recent investigation" })).toBeVisible();
  expect(await page.evaluate(() => JSON.stringify(Object.values(localStorage)))).not.toContain("Private recent investigation");
  await page.getByRole("button", { name: "Sign out", exact: true }).first().click();
  await expect(page.getByRole("link", { name: "Continue: Private recent investigation" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Start here" })).toContainText("Sign in");
});

test("generation before save includes the package and stays usable on mobile", async ({ page }) => {
  await signIn(page); await page.setViewportSize({ width: 390, height: 844 }); await page.emulateMedia({ reducedMotion: "reduce" });
  await page.route("**/api/v1/detections", (route) => route.fulfill({ json: pkg }));
  let savedPackage = false;
  await page.route("**/api/v1/workspace", (route) => { const body = route.request().postDataJSON(); savedPackage = body.detection_package.id === pkg.id; return route.fulfill({ json: { id, ...body } }); });
  await page.goto("/"); await search(page);
  const workflow = page.getByRole("region", { name: "Investigation workflow" });
  await workflow.getByRole("button", { name: "Generate detections" }).click();
  await expect(workflow.getByRole("button", { name: "Export rules" })).toBeEnabled();
  await workflow.getByRole("button", { name: "Save to Workspace" }).click();
  await expect(workflow.getByRole("link", { name: "Review rules" })).toBeVisible(); expect(savedPackage).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test("server cooldown blocks retry and refresh without provider calls", async ({ page }) => {
  await mockOwnerSignIn(page);
  await page.goto("/"); await search(page);
  await expect(page.getByRole("region", { name: "Result overview" })).toContainText("example.test");
  let attempts = 0;
  await page.route("**/api/v1/investigate", (route) => { attempts++; return route.fulfill({ status: 429, headers: { "Retry-After": "60" }, json: { error_code: "rate_limited", retryable: true } }); });
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.getByText(/Retry eligible at/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Refresh now" }).click();
  await expect(page.getByText(/Requests are cooling down until/)).toBeVisible(); expect(attempts).toBe(1);
});

test("Daybreak shows independent animated loaders and respects reduced motion", async ({ page }) => {
  await mockOwnerSignIn(page);
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  let finishNews!: () => void, finishWork!: () => void;
  const news = new Promise<void>(resolve => { finishNews = resolve; });
  const work = new Promise<void>(resolve => { finishWork = resolve; });
  await page.route("**/api/v1/threat-feed/home?*", async route => { await news; await route.fallback(); });
  await page.route("**/api/v1/workspace/start-summary", async route => { await work; await route.fallback(); });
  await page.goto("/");
  const cards = page.locator(".day-start");
  const lenses = cards.locator(".search-loading-lens");
  await expect(lenses).toHaveCount(2);
  await expect(cards.locator(".skeleton")).toHaveCount(0);
  await expect(lenses.first()).toHaveCSS("animation-name", "search-loading-scan");
  finishNews();
  await expect(cards.getByText("No collected reports yet.")).toBeVisible();
  await expect(cards.getByText("Loading recent checks…")).toBeVisible();
  await page.emulateMedia({ reducedMotion: "reduce" });
  await expect(lenses).toHaveCSS("animation-name", "none");
  finishWork();
  await expect(cards.getByText(/No saved checks yet/)).toBeVisible();
  await expect(lenses).toHaveCount(0);
});

test("Daybreak retains input, real saved work and owner navigation on mobile", async ({ page }) => {
  await mockOwnerSignIn(page);
  await page.route("**/api/v1/threat-feed/home?*", route => route.fulfill({ json: {
    sections: { global: { total: 1, items: [{ id: "story", title: "Sample advisory", source_name: "Example publisher", published_at: "2026-01-01T00:00:00Z" }] } },
  } }));
  await page.route("**/api/v1/workspace/start-summary", route => route.fulfill({ json: {
    recent: [{ id, title: "example.test", updated_at: "2026-01-01T00:00:00Z", status: "open" }],
    investigations: 1, draft_detections: 0, open_cases: 0, provider_issues: [], availability: { workspace: true },
  } }));
  await page.goto("/");
  const picker = page.getByLabel("Appearance", { exact: true });
  const input = page.getByLabel("Search one or more IOCs");
  await input.fill("example.test");
  await expect(input).toHaveValue("example.test");
  await picker.selectOption("daybreak");
  await expect(input).toHaveValue("example.test");
  await page.getByRole("button", { name: "Check a list" }).click();
  await expect(input).toHaveAttribute("rows", "5");
  await expect(page.getByRole("link", { name: /Sample advisory/ })).toHaveAttribute("href", "/threat-feed/story");
  await page.reload();
  await expect(picker).toHaveValue("daybreak");
  await expect(page.getByRole("link", { name: /example.test/ })).toHaveAttribute("href", "/workspace/" + id);
  for (const width of [1440, 390, 320]) {
    await page.setViewportSize({ width, height: 940 });
    await expect.poll(() => page.evaluate(() => document.body.scrollWidth <= innerWidth)).toBe(true);
    if (process.env.THREATLENS_VISUAL_CHECK) await page.screenshot({ path: "test-results/day-home-" + width + ".png" });
    if (width < 761) await page.getByRole("button", { name: "More", exact: true }).click();
    await expect(page.getByRole("link", { name: /^Cases/ })).toBeVisible();
    await page.keyboard.press("Escape");
  }
  await page.getByRole("button", { name: "More", exact: true }).click();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByLabel("Default interface").selectOption("classic");
  await expect(picker).toHaveValue("classic");
});

test("Daybreak mode follows the system and remembers an explicit override", async ({page}) => {
  await signIn(page);
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await page.goto("/settings");
  await page.emulateMedia({colorScheme:"dark"});
  const tone = page.getByLabel("Daybreak mode");
  await tone.selectOption("system");
  const surface = page.locator(".appearance-shell");
  const dark = await surface.evaluate(element => getComputedStyle(element).backgroundColor);
  await page.emulateMedia({colorScheme:"light"});
  await expect.poll(() => surface.evaluate(element => getComputedStyle(element).backgroundColor)).not.toBe(dark);
  await tone.selectOption("dark");
  await page.reload();
  await expect(tone).toHaveValue("dark");
  await expect(surface).toHaveCSS("background-color",dark);
});

test("Daybreak phone keeps input while changing scan options and opens Work filters", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 });
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await mockOwnerSignIn(page);
  await page.goto("/");
  const input = page.getByLabel("Search one or more IOCs");
  await input.fill("example.test");
  await page.getByRole("button", { name: "Scan options" }).click();
  await expect.poll(() => page.getByRole("dialog", { name: "Scan options" }).evaluate(el =>
    Math.abs(el.getBoundingClientRect().bottom - innerHeight))).toBeLessThan(2);
  await page.getByLabel("Scan mode").selectOption("fast");
  await page.getByRole("button", { name: "Check a list" }).click();
  await expect(input).toHaveValue("example.test");
  await expect(input).toHaveAttribute("rows", "5");
  await expect(input).toBeFocused();
  await page.getByRole("button", { name: "More", exact: true }).click();
  await page.getByRole("button", { name: "Toggle dark mode" }).click();
  await expect(page.locator(".appearance-shell")).toHaveAttribute("data-tone","dark");
  await page.keyboard.press("Escape");
  await page.getByRole("navigation", { name: "Mobile navigation" }).getByRole("link", { name: "Work" }).click();
  // The default fixture deliberately lacks the investigations array.
  await expect(page.getByRole("alert").filter({ hasText: "Saved checks could not be read" })).toBeVisible();
  await page.route("**/api/v1/workspace*", route => route.fulfill({ json: { investigations: [], total: 0 } }));
  await page.getByRole("button", { name: "Retry saved-data read" }).click();
  await expect(page.getByText(/No saved investigations yet/)).toBeVisible();
  await page.getByRole("button", { name: "Work filters" }).click();
  await expect(page.getByLabel("Filter by severity")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByLabel("Filter by severity")).toBeHidden();
});

test("phone Daybreak destinations fit a narrow viewport and the grab handle dismisses More", async ({page}) => {
  test.setTimeout(90000);
  const errors:string[]=[];
  page.on("pageerror",error=>errors.push(error.message));
  const framework={ enabled:true,status:"ready",framework_version:"1",providers_registered:0,providers:[],summary:null };
  const responses:Record<string, unknown>={
    workspace:{investigations:[],total:0},cases:{cases:[]},
    identity:framework, exposure:framework,correlation:{rules_registered:3,framework_version:"1"},
    "cti/home":home(),"cti/sources":[source()],"cti/posts":{items:[post()],total:1,page:1,page_size:20},
    "cti/runs":[], "cti/settings":settings(), "threat-feed/ioc-reports/sources":[],
    "system/usage":{investigations:{executed:42},detection_engineering:{generated_total:1,by_language:{}}},
    "system/health":{services:[],timestamp:new Date().toISOString(),status:"healthy"},
    "system/config":{threat_intelligence:[]}
  };
  await page.route("**/api/v1/**", route => {
    const path=new URL(route.request().url()).pathname.slice("/api/v1/".length);
    return path in responses ? route.fulfill({json:responses[path]}) : route.fallback();
  });
  await page.setViewportSize({width:360,height:800});
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1","daybreak"));
  await mockOwnerSignIn(page);
  await page.goto("/");
  await page.getByRole("navigation",{name:"Mobile navigation"}).getByText("More").click();
  const menu = page.getByRole("dialog",{name:"All destinations"});
  const grip=menu.locator(".phone-grip");
  await expect(grip).toBeVisible();
  await grip.hover();
  await page.mouse.down();
  await page.mouse.move(172, (await grip.boundingBox())!.y+110, {steps:6});
  await page.mouse.up();
  await expect(menu).toBeHidden();
  for (const route of ["workspace","cases","detections","dashboard","identity","correlation","exposure","settings","settings/cti","intelligence/monitoring"]) {
    await page.goto("/"+route);
    await expect(page.locator("main h1").first()).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    await expect(page.getByText("This page couldn’t load")).toHaveCount(0);
    expect(errors).toEqual([]);
    await expect.poll(() => page.evaluate(() => document.body.scrollWidth <= innerWidth),{message:route}).toBe(true);
    if (process.env.THREATLENS_VISUAL_CHECK) await page.screenshot({path:"test-results/phone-"+route.replace("/","-")+".png"});
  }
  expect(errors).toEqual([]);
});

test("phone paste waits for confirmation and cached coverage never triggers another scan", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await page.addInitScript(() => {
    localStorage.setItem("threatlens:appearance:v1", "daybreak");
    Object.defineProperty(navigator, "clipboard", { value: { readText: async () => "example.test" } });
  });
  await mockOwnerSignIn(page);
  let scans = 0;
  await page.route("**/api/v1/investigate", route => {
    scans++;
    return route.fulfill({ json: { ...snapshot(), cache: { status: "hit", age_seconds: 60 }, new_requests: 0 } });
  });
  await page.goto("/");
  await page.getByRole("button", { name: "Paste from clipboard" }).click();
  await expect(page.getByLabel("Search one or more IOCs")).toHaveValue("example.test");
  expect(scans).toBe(0);
  await page.getByRole("button", { name: "Investigate", exact: true }).click();
  const coverage = page.getByRole("button", { name: /Provider coverage/ });
  await expect(coverage).toContainText("0 new requests");
  await coverage.click();
  const panel = page.getByRole("dialog", { name: "Provider coverage" });
  await expect(panel).toContainText("original scan");
  expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await page.keyboard.press("Escape");
  await expect(coverage).toBeFocused();
  expect(scans).toBe(1);
});
