import { test, expect } from "@playwright/test";
import { mockOwnerSignIn } from "./owner-auth";

test("installation metadata and owner install controls", async ({ page }) => {
  await mockOwnerSignIn(page);
  await page.goto("/settings");
  const manifest = await page.locator('link[rel="manifest"]').getAttribute("href");
  const data = await (await page.request.get(manifest!)).json();
  expect(data).toMatchObject({ scope: "/", start_url: "/", display: "standalone" });
  expect(data.icons.map((icon: { sizes: string }) => icon.sizes)).toEqual(expect.arrayContaining(["192x192", "512x512"]));
  for (const icon of data.icons) expect((await page.request.get(icon.src)).headers()["content-type"]).toBe("image/png");
  await expect(page.getByText("ThreatLens app", { exact: true })).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(Object.assign(new Event("beforeinstallprompt"), {
    prompt: async () => {}, userChoice: Promise.resolve({ outcome: "accepted" }),
  })));
  await page.getByRole("button", { name: "Install ThreatLens" }).click();
  await expect(page.getByText("Installation requested.")).toBeVisible();
  await page.evaluate(() => window.dispatchEvent(new Event("appinstalled")));
  await expect(page.getByText("Installed app", { exact: true })).toBeVisible();
});

test("offline fallback serves documents only and never saves private responses", async ({ page, context }) => {
  await page.goto("/");
  // The dev server leaves registration to this isolated browser context.
  await page.evaluate(async () => {
    await navigator.serviceWorker.register("/sw.js");
    await navigator.serviceWorker.ready;
  });
  await page.waitForFunction(() => !!navigator.serviceWorker.controller);
  await page.evaluate(()=>localStorage.setItem("threatlens.offline.news.v1",JSON.stringify([
    {id:"sample",title:"Saved report",source:"Sample",published:"2026-01-01",summary:"<img> Public excerpt"}
  ])));
  await context.setOffline(true);
  const response = await page.goto("/workspace?offline=1");
  expect(response?.status()).toBe(503);
  await expect(page.getByRole("heading", { name: "Unable to connect" })).toBeVisible();
  await page.getByText("Saved report").click();
  await expect(page.getByText(/<img> Public excerpt/)).toBeVisible();
  await expect(page.locator("#stories img")).toHaveCount(0);
  expect(await page.evaluate(async () => caches.keys())).toEqual([]);
  await context.setOffline(false);
  await expect(page.getByRole("heading",{name:"Connection restored"})).toBeVisible();
  await expect(page.getByText(/<img> Public excerpt/)).toBeVisible();
  await page.getByRole("link", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "Unable to connect" })).toHaveCount(0);
  await expect(page).toHaveURL(/workspace\?offline=1/);
});

test("mobile backup shows merge counts and requires fresh consent",async ({page})=>{
  await page.setViewportSize({width:360,height:780});
  await page.addInitScript(()=>localStorage.setItem("threatlens:appearance:v1","daybreak"));
  await mockOwnerSignIn(page);
  let writes=0;
  await page.route("**/api/v1/backup/validate",route=>route.fulfill({json:{
    valid:true,investigations:4,cases:2,conflicts:3,added:3,updated:1,kept:2,errors:[]
  }}));
  await page.route("**/api/v1/backup/restore",route=>{writes++;return route.fulfill({json:{}});});
  await page.goto("/settings");
  await page.getByRole("link",{name:"Backup & restore",exact:true}).click();
  const file={name:"example.json",mimeType:"application/json",buffer:Buffer.from("{}")};
  await page.locator("#backup-file").setInputFiles(file);
  await expect(page.locator("#backups .ops-counts")).toContainText("2Unchanged");
  await page.getByRole("button",{name:"Restore with safe merge"}).click();
  const confirm=page.getByRole("button",{name:"Confirm restore"});
  await expect(confirm).toBeDisabled();
  await page.getByLabel("Merge these records").check();
  await expect(confirm).toBeEnabled();
  await page.locator("#backup-file").setInputFiles(file);
  await expect(confirm).toHaveCount(0);
  expect(writes).toBe(0);
});
