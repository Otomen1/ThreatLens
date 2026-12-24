import { expect, test } from "@playwright/test";
import { mockOwnerSignIn } from "./owner-auth";
test.beforeEach(async ({ page }) => { await mockOwnerSignIn(page); });

const investigation: Record<string, any> = {
  id: "11111111-1111-4111-8111-111111111111",
  title: "Domain: example.test",
  summary: "Fixture investigation",
  status: "open",
  severity: 3,
  investigation_type: "domain",
  tags: [], metadata: {}, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z",
  investigation_summary: null, correlation_summary: null,
  detection_package: {
    id: "pkg_fixture",
    metadata: { engine_version: "1.0", source_engine_version: "1.0", entity_type: "domain", entity_value: "example.test", generated_at: "2026-01-01T00:00:00Z", source_finding_count: 1, source_posture: 3 },
    artifacts: [{ id: "det_fixture", language: "sigma", target: { language: "sigma", platform: "generic", product: null }, title: "Malicious domain: example.test", description: "Fixture", content: "title: Fixture\nlogsource: {category: dns}\ndetection: {selection: {query: example.test}, condition: selection}", severity: 3, category: "dns", capabilities: ["ioc_match"], source_finding_ids: ["f1"], references: [], validation: { status: "valid", validator: "threatlens.structural", level: "structural", messages: [] }, review_status: "draft", review_note: "", reviewed_at: null, reviewed_by: null, rule_id: "rule_fixture", metadata: { mapping_profile: "generic", mapping_version: "1" } }],
    languages: ["sigma"], references: [], source_finding_ids: ["f1"], generation_issues: [],
  },
};

test.beforeEach(async ({ page }) => {
  await page.route(/workspace/, async (route) => {
    if (route.request().resourceType() === "document") {
      await route.continue();
      return;
    }
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/navigation-summary")) {
      await route.fulfill({json:{investigations:1, draft_detections:1, open_cases:0}});
      return;
    }
    if (path.endsWith(`/${investigation.id}`)) {
      await route.fulfill({ json: investigation });
      return;
    }
    await route.fulfill({
      json: {
        investigations: [{
          id: investigation.id, title: investigation.title, summary: investigation.summary,
          status: investigation.status, severity: investigation.severity,
          investigation_type: investigation.investigation_type, tags: [],
          created_at: investigation.created_at, updated_at: investigation.updated_at,
        }],
        total: 1,
      },
    });
  });
});

test("opens a saved IOC, reviews its generated rule, and exposes export", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: /sign in/i })).toBeVisible();
  await page.goto("/detections");
  await expect(page.getByRole("heading", { name: "Detection Workspace" })).toBeVisible();
  const iocTitles = page.getByText("Malicious domain: example.test");
  await expect(iocTitles.first()).toBeVisible();
  await iocTitles.first().click();
  await iocTitles.nth(1).click();
  await expect(page.getByRole("button", { name: /download/i })).toBeVisible();
  await page.evaluate(() => { Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: async () => {} } }); });
  const copy = page.getByRole("button", { name: "Copy rule", exact: true });
  const before = await copy.boundingBox();
  await copy.click();
  await expect(copy).toHaveAttribute("data-copied", "true");
  expect((await copy.boundingBox())!.width).toBe(before!.width);
  await copy.click();
  await expect(copy).toHaveAttribute("data-copied", "true");
  await expect(copy).toHaveAttribute("data-copied", "false", { timeout: 3000 });
  await page.evaluate(() => { Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: async () => { throw new Error("blocked"); } } }); });
  await copy.click();
  await expect(copy).toHaveAttribute("data-copied", "false");
  await expect(page.getByRole("alert").filter({ hasText: "Clipboard access is unavailable" })).toBeVisible();
});

test("shows partial generation warnings", async ({ page }) => {
  investigation.detection_package.generation_issues = [{ generator: "yara", language: "yara", error_category: "RuntimeError", message: "Generator failed", affected_finding_ids: ["f1"] }];
  await page.goto("/detections");
  await expect(page.getByText(/Some detection formats failed/)).toBeVisible();
});

test("rule pagination survives reload and reset preserves investigation scope", async ({ page }) => {
  const record = { ...investigation, detection_package: { ...investigation.detection_package, artifacts: Array.from({ length: 25 }, (_, index) => ({ ...investigation.detection_package.artifacts[0], id: `rule-${index}`, title: `Malicious domain: ${String(index).padStart(2, "0")}.test` })) } };
  await page.route(`**/api/v1/workspace/${investigation.id}`, (route) => route.fulfill({ json: record }));
  await page.goto(`/detections?investigation=${investigation.id}&page_size=10&page=2`);
  await expect(page.getByText("Page 2 of 3", { exact: true })).toBeVisible();
  await page.reload();
  await expect(page.getByText("Page 2 of 3", { exact: true })).toBeVisible();
  await page.getByRole("combobox", { name: "Filter by severity" }).selectOption("3");
  await expect(page.getByText("Page 1 of 3", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Reset filters", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.has("severity")).toBe(false);
  expect(new URL(page.url()).searchParams.get("investigation")).toBe(investigation.id);
  await expect(page.getByRole("combobox", { name: "Rules per page" })).toHaveValue("10");
});

test("phone reviews only selected drafts, compares and exports a locked version", async ({page}) => {
  await page.setViewportSize({width:360, height:780});
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1","daybreak"));
  const saved = structuredClone(investigation);
  const original = saved.detection_package.artifacts[0];
  saved.detection_package.artifacts.push({...original, id:"another", language:"splunk_spl"});
  await page.route("**/api/v1/workspace/" + saved.id, route => {
    if (route.request().method() === "PUT") Object.assign(saved,route.request().postDataJSON());
    return route.fulfill({json:saved});
  });
  await page.goto("/detections");
  await page.getByRole("button",{name:"To review",exact:true}).click();
  await page.locator(".ioc-review > summary").click();
  await page.getByLabel("Select Sigma rule").check();
  await page.getByRole("button",{name:"Review selected (1)"}).click();
  await expect(page.locator(".review-line")).toHaveCount(1);
  expect(saved.detection_package.artifacts[1].review_status).toBe("draft");
  await page.getByRole("button",{name:"All",exact:true}).click();
  await page.locator(".review-rule > summary").first().click();
  const rule = page.locator(".review-rule").first();
  await rule.getByRole("button",{name:"Review note"}).click();
  await rule.getByLabel("Analyst note").fill("Evidence checked");
  await rule.getByRole("button",{name:"Close review note"}).click();
  await rule.getByRole("button",{name:"Approve",exact:true}).click();
  await expect(rule.getByRole("button",{name:"Reject"})).toBeDisabled();
  await rule.getByRole("button",{name:"Compare versions"}).click();
  await rule.getByLabel("First version").selectOption("0");
  await expect(rule.getByLabel("Second version")).toHaveValue("2");
  await expect(rule.locator(".version-compare")).toContainText("Evidence checked");
  await expect(rule.locator(".version-compare")).toContainText("Approved · locked");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  const download = page.waitForEvent("download");
  await rule.getByRole("button",{name:"Export v1"}).click();
  expect((await download).suggestedFilename()).toMatch(/\.v1$/);
});

test("opens detections without fetching records that have no package",async ({page}) => {
  const records = Array.from({length:40},(_,i)=>({
    id:i ? "no-rules-" + i : investigation.id, has_detections:i === 0,
  }));
  let details = 0;
  await page.route("**/api/v1/workspace**",async route=>{
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith("/workspace")) return route.fulfill({json:{investigations:records,total:records.length}});
    if (path.endsWith("navigation-summary")) return route.fallback();
    details++;
    await new Promise(resolve => setTimeout(resolve,40));
    return route.fulfill({json:path.endsWith(investigation.id) ? investigation : {id:path,title:path,detection_package:null}});
  });
  await page.goto("/detections");
  await expect(page.locator(".ioc-review")).toHaveCount(1);
  details = 0;
  const start = Date.now();
  await page.reload();
  await expect(page.locator(".ioc-review")).toHaveCount(1);
  console.log("Loaded 40-record workspace in", Date.now()-start, "ms with", details, "detail requests");
  expect(details).toBe(1);
});
