import {expect,it,vi,afterEach} from "vitest";
import {coverage,personalize,readInterests} from "./newsInterests";
import type { FeedItem } from "./api/threatFeed";
import {reversible} from "./feedUndo";

const a = {id:"a",source_id:"talos",region:"global",title:"CVE-2026-1234",topic:"research",url:"https://example.com/a"} as FeedItem;
const b = {...a,id:"b",source_id:"huntress",region:"malaysia" as const,url:"https://example.com/b"};
afterEach(()=>vi.unstubAllGlobals());
it("ranks matches without removing or reordering ties in Latest",()=>{
  const list=[a,b];
  expect(personalize(list,["cve"])).toEqual(list);
  expect(personalize(list,["malaysia","source:huntress"])).toEqual([b,a]);
  expect(list[0]).toBe(a);
});
it("requires exact evidence across publishers",()=>{
  expect(coverage(a,[a,b])[0].reason).toBe("CVE-2026-1234");
  expect(coverage(a,[{...b,title:"CVE-2026-12345"}])).toEqual([]);
  expect(coverage({...a,title:"Phishing"},[{...b,title:"Phishing"}])).toEqual([]);
});
it("rejects malformed preferences and stale undo",()=>{
  let data="broken";
  vi.stubGlobal("localStorage",{getItem:()=>data});
  expect(readInterests()).toEqual([]);
  const result=reversible("read",()=>{data="after";});
  data="newer";expect(result.undo).toThrow();
});
