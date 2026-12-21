import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { offlineKey, offlineStories, toggleOffline } from "./offlineReading";
import { badgeKey, refreshBadge } from "./phone";
import { markFeedRead } from "./feedDisplay";

beforeEach(() => {
  const data = new Map<string,string>();
  vi.stubGlobal("localStorage", {
    getItem: (k:string) => data.get(k) ?? null,
    setItem: (k:string,v:string) => data.set(k,v),
  });
  vi.stubGlobal("window", {dispatchEvent:vi.fn()});
});
afterEach(() => vi.unstubAllGlobals());

it("keeps only public summary fields and allows removal at capacity", () => {
  localStorage.setItem(offlineKey,"broken");
  expect(offlineStories()).toEqual([]);
  const story = {id:"0", title:"Report", source:"Sample", published:"2026-01-01", summary:"Public excerpt", extra:"excluded"};
  for(let i=0;i<50;i++) toggleOffline({...story,id:String(i)});
  expect(offlineStories()).toHaveLength(50);
  expect(localStorage.getItem(offlineKey)).not.toContain("excluded");
  expect(()=>toggleOffline({...story,id:"51"})).toThrow(/Remove a saved summary/);
  expect(toggleOffline(story)).toBe(false);
  expect(offlineStories()).toHaveLength(49);
});

it("counts unread news from the last ten only after opt-in", () => {
  const setAppBadge=vi.fn().mockResolvedValue(undefined);
  const clearAppBadge=vi.fn().mockResolvedValue(undefined);
  vi.stubGlobal("navigator",{setAppBadge,clearAppBadge});
  const ids=Array.from({length:12},(_,i)=>String(i));
  refreshBadge(ids);
  expect(setAppBadge).not.toHaveBeenCalled();
  localStorage.setItem(badgeKey,"on");
  refreshBadge(ids);
  expect(setAppBadge).toHaveBeenCalledWith(10);
  markFeedRead("news","1");
  refreshBadge();
  expect(setAppBadge).toHaveBeenLastCalledWith(9);
  refreshBadge(["1"]);
  expect(clearAppBadge).toHaveBeenCalledOnce();
});
