import { expect, test, type Page } from "@playwright/test";
import { mockOwnerSignIn } from "./owner-auth";

const now = new Date().toISOString();
const title = "Synthetic vendor advisory with a deliberately long headline about affected products, published security updates, and source-reported intelligence for analysts reviewing the complete report";
const article = { id: "polish-news", title, source_id: "talos", source_name: "Cisco Talos", source_kind: "rss", url: "https://example.test/report", excerpt: "Synthetic publisher metadata", summary: "A synthetic summary for layout verification.", published_at: now, region: "global", region_reasons: ["No explicit regional targeting in source metadata"], relevance: "general", topic: "advisory", severity: null, entities: [] };
const vulnerability = { id: "CVE-2026-12345", cve_id: "CVE-2026-12345", title, description: "Synthetic source-provided description.", products: ["Example product with an explicitly supplied long name"], sources: ["NVD"], scores: [], severity: null, published_at: now, updated_at: now, activity_at: now, references: [], reports: [], reported_zero_day: false, known_exploited: false, kev_added_at: null };
const ioc = { id: "polish-ioc", title: "Synthetic vendor IOC report", vendor: "talos", path: "reports/indicators.txt", source_url: "https://example.test/iocs", article_url: null, published_at: now, activity_at: now, collected_at: now, commit: "a".repeat(40), blob: "b".repeat(40), parser_version: "1", license: "CC0", license_url: "https://example.test/license", attribution: "Cisco Talos", indicator_count: 0, types: [], warnings: [], withdrawn: false };

async function fixtures(page: Page) {
  const requests: string[] = [], errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname; requests.push(path);
    if (path.endsWith("/home")) return route.fulfill({ json: { generated_at: now, summary: { regions: { global: { total: 10, recent: 10 }, malaysia: { total: 0, recent: 0 }, southeast_asia: { total: 0, recent: 0 } }, critical: 0, new_iocs: 0, source_errors: 0, last_refreshed_at: now }, sections: { global: { total: 10, items: Array.from({ length: 10 }, (_, i) => ({ ...article, id: i ? `news-${i}` : article.id })) }, malaysia: { total: 0, items: [] }, southeast_asia: { total: 0, items: [] } } } });
    if (path.endsWith(`/items/${article.id}`)) return route.fulfill({ json: article });
    if (path.endsWith("/vulnerabilities")) return route.fulfill({ json: { items: [vulnerability], total: 1, page: 1, page_size: 20, sources: ["NVD"], published_24h: 1, zero_days_24h: 0, kev_added_24h: 0, last_synced_at: now, sync_status: "current", generated_at: now } });
    if (path.endsWith(`/vulnerabilities/${vulnerability.id}`)) return route.fulfill({ json: vulnerability });
    if (path.endsWith("/ioc-reports")) return route.fulfill({ json: { items: [ioc], total: 1, page: 1, page_size: 20, sources: [], unique_indicators: 0, recent_indicators: 0, generated_at: now } });
    if (path.endsWith("/activity")) return route.fulfill({ status: 503, json: {} });
    return route.fulfill({ json: { items: [], sources: [], links: [], cves: [] } });
  });
  return { requests, errors };
}
async function screenshot(page: Page, name: string) {
  if (process.env.THREATLENS_VISUAL_CHECK === "1") {
    await page.evaluate(() => scrollTo(0, 0));
    await page.screenshot({ path: `test-results/polish-${name}.png`, fullPage: true });
    if (name.startsWith("news")) await page.screenshot({ path: `test-results/polish-${name}-viewport.png` });
  }
}

test("Midnight Slate retains the route and docks previews on desktop", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const { errors } = await fixtures(page);
  await page.goto("/threat-feed?tab=news");
  const appearance = page.getByLabel("Appearance", { exact: true });
  await expect(appearance).toHaveValue("classic");
  await appearance.selectOption("midnight-slate");
  await expect(page).toHaveURL(/\/threat-feed\?tab=news$/);
  await expect(page.getByRole("link", { name: "Threat Feed", exact: true })).toHaveAttribute("aria-current", "page");
  await page.reload();
  await expect(appearance).toHaveValue("midnight-slate");
  const preview = page.getByRole("button", { name: `Preview ${title}`, exact: true }).first();
  await preview.click();
  const dialog = page.getByRole("dialog", { name: title });
  await expect(dialog).toHaveAttribute("data-docked", "true");
  expect(await dialog.evaluate(node => node.matches(":modal"))).toBe(false);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.setViewportSize({ width: 390, height: 800 });
  await expect(dialog).toHaveAttribute("data-docked", "false");
  await expect.poll(() => dialog.evaluate(node => node.matches(":modal"))).toBe(true);
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await appearance.selectOption("classic");
  await expect(page).toHaveURL(/\/threat-feed\?tab=news$/);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(errors).toEqual([]);
});

for (const width of [390, 1024, 1440]) {
  test(`feed hierarchy, long-title preview and adaptive navigation at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { requests, errors } = await fixtures(page);
    await page.goto("/threat-feed");
    const stats = page.getByRole("region", { name: "News activity" }), toolbar = page.getByRole("region", { name: "Feed toolbar" });
    await expect(stats).toBeVisible(); await expect(toolbar).toBeVisible();
    expect((await stats.boundingBox())!.y).toBeLessThan((await toolbar.boundingBox())!.y);
    await expect(toolbar.getByRole("button", { name: "Reload saved data", exact: true })).toBeVisible();
    const table = page.getByRole("table", { name: "Latest 10 news" });
    const row = table.getByRole("row").filter({ has: page.getByRole("link", { name: title, exact: true }) }).first();
    const headline = row.getByRole("link", { name: title, exact: true });
    expect((await headline.boundingBox())!.height).toBeLessThanOrEqual(49);
    const before = (await table.boundingBox())!.x;
    await table.evaluate((node) => scrollTo(0, node.getBoundingClientRect().top + scrollY + 120));
    const views = page.getByRole("navigation", { name: "Threat Feed views" });
    await expect(views).toHaveAttribute("data-docked", String(width >= 1280));
    expect((await table.boundingBox())!.x).toBe(before);
    await row.getByRole("button", { name: `Preview ${title}`, exact: true }).focus(); await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: title });
    await expect(dialog.getByRole("heading", { name: title, exact: true })).toBeVisible();
    await page.keyboard.press("Escape"); await expect(dialog).toHaveCount(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await screenshot(page, `news-${width}`);
    await page.goto("/threat-feed?tab=vulnerabilities");
    await expect(page.getByRole("columnheader", { name: "CVE / Title", exact: true })).toBeVisible();
    expect((await page.getByRole("region", { name: "Vulnerability activity" }).boundingBox())!.y).toBeLessThan((await toolbar.boundingBox())!.y);
    await screenshot(page, `vulnerabilities-${width}`);
    await page.getByRole("link", { name: vulnerability.cve_id, exact: true }).click();
    const facts = page.getByRole("complementary", { name: "Vulnerability facts" });
    await expect(facts).toBeVisible(); await expect(page.getByRole("heading", { name: "Description", exact: true })).toBeVisible();
    await screenshot(page, `detail-${width}`);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.goto("/threat-feed?tab=iocs");
    await expect(page.getByRole("link", { name: ioc.title, exact: true })).toBeVisible();
    expect(await page.getByText("Source coverage and synchronization", { exact: true }).evaluate((node) => (node.parentElement as HTMLDetailsElement).open)).toBe(false);
    await screenshot(page, `iocs-${width}`);
    await mockOwnerSignIn(page); await page.goto(`/threat-feed?tab=poc&cve=${vulnerability.cve_id}`);
    await expect(page.getByRole("textbox", { name: "CVE identifier", exact: true })).toHaveValue(vulnerability.cve_id);
    await expect(page.getByText("Not locally tested", { exact: false })).toBeVisible();
    await screenshot(page, `poc-${width}`);
    expect(requests.some((path) => /investigate|poc\/lookup|\/refresh$/.test(path))).toBe(false);
    expect(errors).toEqual([]);
  });
}

test("narrow layout with enlarged text keeps controls and detail actions usable", async ({ page }) => {
  await page.setViewportSize({ width: 640, height: 900 }); await fixtures(page);
  await page.goto("/threat-feed");
  await expect(page.getByRole("heading", { name: "Latest 10 news", exact: true })).toBeVisible();
  await page.evaluate(() => { document.documentElement.style.fontSize = "20px"; });
  await expect(page.getByRole("button", { name: "Reload saved data", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole("link", { name: title, exact: true }).first().click();
  await expect(page.getByRole("link", { name: "Read at publisher ↗", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save locally", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("Daybreak news keeps the table, regional links and mobile navigation", async ({ page }) => {
  const { errors } = await fixtures(page);
  await page.goto("/");
  await page.getByLabel("Appearance", { exact: true }).selectOption("daybreak");
  await expect(page.getByRole("heading", { name: "Latest stories" })).toBeVisible();
  await page.getByRole("link", { name: /Open feed/ }).click();
  const stories = page.locator(".story-list article");
  await expect(stories).toHaveCount(5);
  await expect(stories.first().locator(".story-title")).toContainText(title);
  await expect(stories.first().locator("img")).toHaveAttribute("src", "/daybreak/topics/official-advisory.webp");
  await stories.first().getByRole("button", { name: /^Bookmark / }).click();
  await expect(stories.first().getByRole("button", { name: /^Remove bookmark/ })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: /Show 5 more/ }).click();
  await page.evaluate(() => window.scrollTo(0, 0));
  await expect(stories).toHaveCount(10);
  await expect(page.getByRole("table", { name: "Latest 10 news" })).toBeVisible();
  await expect(page.locator(".day-briefing a")).toHaveCount(3);
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 920 });
    await expect(page.getByLabel("Appearance", { exact: true })).toHaveValue("daybreak");
    await expect.poll(() => page.evaluate(() => document.body.scrollWidth <= innerWidth)).toBe(true);
    await page.evaluate(() => window.scrollTo(0, 0));
    if (process.env.THREATLENS_VISUAL_CHECK) await page.screenshot({ path: "test-results/day-feed-" + width + ".png" });
  }
  await page.getByRole("link", { name: "Vulnerabilities", exact: true }).click();
  await expect(page.getByText(vulnerability.id, { exact: true }).first()).toBeVisible();
  await expect(page.getByLabel("Vulnerability activity")).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 920 });
    await expect.poll(() => page.evaluate(() => document.body.scrollWidth <= innerWidth)).toBe(true);
    if (process.env.THREATLENS_VISUAL_CHECK) await page.screenshot({ path: "test-results/day-vuln-" + width + ".png" });
  }
  expect(errors).toEqual([]);
});

test("Daybreak shows stories before the activity brief and opens a cold vulnerability tab immediately", async ({ page }) => {
  const { requests } = await fixtures(page);
  let releaseBrief!: () => void;
  let releaseRecords!: () => void;
  const brief = new Promise<void>(resolve => { releaseBrief = resolve; });
  const records = new Promise<void>(resolve => { releaseRecords = resolve; });
  await page.route("**/api/v1/threat-feed/activity**", async route => { await brief; await route.fallback(); });
  await page.route("**/api/v1/threat-feed/vulnerabilities**", async route => { await records; await route.fallback(); });
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await page.goto("/threat-feed");
  await expect(page.locator(".story-list article")).toHaveCount(5);
  await expect(page.getByText("Loading stored activity…")).toBeVisible();
  await page.getByText("Filters ▾", { exact: true }).click();
  await expect(page.getByLabel("Search threat feed", { exact: true })).toBeVisible();
  await page.getByText("Filters ▾", { exact: true }).click();
  await page.getByRole("link", { name: "Vulnerabilities", exact: true }).click();
  await expect(page.getByText("Loading vulnerabilities…")).toBeVisible();
  await expect(page.getByLabel("Vulnerability severity")).toBeVisible();
  releaseRecords();
  await expect(page.getByText(vulnerability.id, { exact: true }).first()).toBeVisible();
  releaseBrief();
  await page.getByRole("link", { name: "News", exact: true }).click();
  await expect(page.locator(".story-list article")).toHaveCount(5);
  expect(requests.filter(path => path.endsWith("/home"))).toHaveLength(1);
  expect(requests.some(path => path.endsWith("/refresh"))).toBe(false);
});

test("Daybreak preserves the expanded news list and order after reading a later story", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await fixtures(page);
  await page.route("**/api/v1/threat-feed/items/news-*", route =>
    route.fulfill({ json: { ...article, id: route.request().url().split("/").pop() } }));
  await page.goto("/threat-feed");
  const order = page.getByLabel("Sort latest ten stories");
  await order.selectOption("oldest");
  await expect(order).toHaveValue("oldest");
  await page.getByRole("button", { name: /Show 5 more/ }).click();
  const titles = page.locator(".story-title");
  await expect(titles).toHaveCount(10);
  const story = titles.nth(8);
  const href = await story.getAttribute("href");
  await story.click();
  await expect(page.getByRole("heading", { name: title })).toBeVisible();
  await page.goBack();
  await expect(order).toHaveValue("oldest");
  await expect(titles).toHaveCount(10);
  await expect(story).toHaveAttribute("href", href!);
  await expect(story).toBeInViewport();
});

test("Daybreak mobile IOC reports put results before secondary filters", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await fixtures(page);
  await page.goto("/threat-feed?tab=iocs");
  await expect(page.getByRole("link", { name: ioc.title }).first()).toBeInViewport();
  const vendor = page.getByLabel("IOC vendor", { exact: true });
  await expect(vendor).toBeHidden();
  await page.getByRole("button", { name: "Filters", exact: true }).click();
  await expect(vendor).toBeVisible();
  await expect.poll(() => page.evaluate(() => document.body.scrollWidth <= innerWidth)).toBe(true);
});

test("Daybreak reading controls follow the chosen story order", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await fixtures(page);
  await page.route("**/api/v1/threat-feed/items/news-*", route =>
    route.fulfill({ json: { ...article, id: route.request().url().split("/").pop() } }));
  await page.goto("/threat-feed");
  const titles = page.locator(".story-title");
  const second = await titles.nth(1).getAttribute("href");
  await titles.first().click();
  const large = page.getByRole("button", { name: "Larger text" });
  await large.click();
  await page.getByRole("link", { name: "Next →" }).click();
  await expect(page).toHaveURL(second!);
  await expect(large).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("link", { name: "← Previous" })).toBeVisible();
});

test("Daybreak keeps feed navigation reachable across desktop and mobile", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await fixtures(page);
  await page.setViewportSize({ width: 1440, height: 750 });
  await page.goto("/threat-feed");
  const rail = page.getByRole("navigation", { name: "Primary navigation" });
  await expect(rail.getByRole("link", { name: "Threat Feed" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("link", { name: "Sign in" })).toHaveCount(1);
  const lead = page.locator(".story-list article").first();
  await expect(lead.getByText("Latest story")).toBeVisible();
  const left = (await lead.boundingBox())!.x;
  await page.evaluate(() => window.scrollTo(0, 400));
  await expect(page.locator(".feed-header-slot header")).toHaveAttribute("data-compact", "true");
  await expect(page.getByLabel("Threat Feed views")).toBeInViewport();
  expect((await lead.boundingBox())!.x).toBe(left);
  await page.setViewportSize({ width: 390, height: 755 });
  await expect(rail).toBeHidden();
  const more = page.getByRole("button", { name: "More", exact: true });
  await more.click();
  await expect(page.getByRole("dialog", { name: "All destinations" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(more).toBeFocused();
  await expect(page.getByLabel("Threat Feed views")).toBeInViewport();
});

test("Daybreak phone sheets keep the feed accessible and submit only on request", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  await fixtures(page);
  await page.goto("/threat-feed");
  await expect(page.getByRole("link", { name: /^Malaysia ·/ })).toBeInViewport();
  await page.getByRole("button", { name: "Filters", exact: true }).click();
  const sheet = page.getByRole("dialog", { name: "Filters" });
  await expect(sheet.getByLabel("Sort latest ten stories")).toBeVisible();
  await sheet.getByRole("button", { name: "Done" }).click();
  await expect(sheet).toBeHidden();
  await page.getByRole("button", { name: "Search the feed" }).click();
  const search = page.getByLabel("Search all threat intelligence");
  await expect(search).toBeFocused();
  await search.fill("sample");
  await expect(page).toHaveURL(/threat-feed$/);
  await search.press("Enter");
  await expect(page).toHaveURL(/view=search&q=sample/);
  await expect(search).toBeHidden();
  await expect(page.getByText("Search unavailable. Try searching again.")).toBeVisible();
  await page.route("**/api/v1/threat-feed/search?*", route => route.fulfill({
    json: { groups: { news: { items: [], total: 0, page: 1 } } },
  }));
  await page.getByRole("button", { name: "Search the feed" }).click();
  await search.fill("updated");
  await search.press("Enter");
  await expect(page.getByText("No stored matches.")).toBeVisible();
});

test("Daybreak phone gestures preserve manual collection and provide visible alternatives", async ({ page }) => {
  await page.setViewportSize({width:390, height:844});
  await page.addInitScript(() => localStorage.setItem("threatlens:appearance:v1", "daybreak"));
  const {requests,errors} = await fixtures(page);
  await page.goto("/threat-feed");
  const stories = page.locator(".story-list").first();
  await expect(stories).toBeVisible();
  const swipe = (dx: number, dy: number, target="main:visible") => page.locator(target).first().evaluate((el, delta) => {
    const point = (x:number,y:number) => new Touch({ identifier:1, target:el, clientX:x, clientY:y });
    const from = point(190,270), to = point(190 + delta.dx,270 + delta.dy);
    el.dispatchEvent(new TouchEvent("touchstart",{bubbles:true,touches:[from]}));
    el.dispatchEvent(new TouchEvent("touchmove",{bubbles:true,touches:[to]}));
    el.dispatchEvent(new TouchEvent("touchend",{bubbles:true,changedTouches:[to]}));
  }, {dx,dy});
  await stories.locator(".phone-art").first().click();
  await expect(page.getByRole("button", {name:"Copy headline"})).toBeVisible();
  await page.keyboard.press("Escape");
  await page.evaluate(() => window.scrollTo(0,0));
  const before = requests.filter(x => x.endsWith("/home")).length;
  await swipe(-110,0,"article[data-story]");
  await expect(stories.locator(".story-actions .story-save").first()).toHaveAttribute("aria-pressed","true");
  await swipe(110,0,"article[data-story]");
  await expect(stories.locator(".story-title").first()).toHaveAttribute("data-read","true");
  await page.getByRole("button",{name:"Undo",exact:true}).click();
  await expect(stories.locator(".story-title").first()).toHaveAttribute("data-read","false");
  await swipe(-110,0,"article[data-story]");
  await page.getByRole("button",{name:"Undo",exact:true}).click();
  await expect(stories.locator(".story-actions .story-save").first()).toHaveAttribute("aria-pressed","true");
  await swipe(0,120);
  await expect.poll(() => requests.filter(x => x.endsWith("/home")).length).toBeGreaterThan(before);
  expect(requests.some(x => x.endsWith("/refresh"))).toBe(false);
  await swipe(-110,4);
  await expect(page).toHaveURL(/tab=vulnerabilities/);
  await swipe(110,0);
  await expect(page).toHaveURL(/tab=news/);
  await stories.locator(".story-title").first().click();
  await expect(page.locator("main a[data-phone-back]")).toBeVisible();
  await swipe(110,0);
  await expect(stories).toBeVisible();
  expect(errors).toEqual([]);
});

test("desktop reading pane follows story selection and closes without leaving the list",async({page})=>{
  await page.setViewportSize({width:1440,height:920});
  await page.addInitScript(()=>localStorage.setItem("threatlens:appearance:v1","daybreak"));
  const {errors}=await fixtures(page);
  await page.goto("/threat-feed");
  const open=page.locator(".story-list .beside");
  await open.first().click();
  const pane=page.getByRole("complementary",{name:"Reading pane"});
  await expect(pane).toBeVisible();
  await expect(pane.getByRole("heading",{name:title})).toBeVisible();
  await open.nth(1).click();
  await expect(pane.getByText("Open full details")).toHaveAttribute("href",await page.locator(".story-title").nth(1).getAttribute("href") as string);
  await page.keyboard.press("Escape");
  await expect(pane).toHaveCount(0);
  await expect(open.nth(1)).toBeFocused();
  expect(errors).toEqual([]);
});

test("Daybreak tabs restore expanded list, sort and reading position", async({page})=>{
  await page.addInitScript(()=>localStorage.setItem("threatlens:appearance:v1","daybreak"));
  await fixtures(page);
  await page.goto("/threat-feed?stories=10&order=oldest");
  await expect(page.locator(".story-title")).toHaveCount(10);
  await page.evaluate(()=>scrollTo(0,420));
  const tabs=page.getByRole("navigation",{name:"Threat Feed views"});
  await tabs.getByRole("link",{name:"Vulnerabilities"}).evaluate(el=>(el as HTMLElement).click());
  await expect(page).toHaveURL(/tab=vulnerabilities/);
  await tabs.getByRole("link",{name:"News"}).click();
  await expect(page.getByLabel("Sort latest ten stories")).toHaveValue("oldest");
  await expect(page.locator(".story-title")).toHaveCount(10);
  await expect.poll(()=>page.evaluate(()=>window.scrollY)).toBeGreaterThan(300);
});
