import {expect,it,vi,afterEach} from "vitest";
import {coverage,personalize,readInterests} from "./newsInterests";
import type { FeedItem } from "./api/threatFeed";
import {markFeedReadMany,readFeedReading} from "./feedDisplay";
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
  expect(coverage(a,[{...b,title:"Different",url:a.url+"?utm_source=source"}])[0].reason).toBe("Same source link");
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

it("undoes consecutive reads independently",()=>{
  const store=new Map<string,string>();
  vi.stubGlobal("localStorage",{getItem:(key:string)=>store.get(key)??null,setItem:(key:string,v:string)=>store.set(key,v)});
  vi.stubGlobal("window",{dispatchEvent:vi.fn()});
  const first=reversible("read",()=>markFeedReadMany("news",["a"]));
  const second=reversible("read",()=>markFeedReadMany("news",["b"]));
  first.undo();
  expect([...readFeedReading()]).toEqual(["news:b"]);
  second.undo();
  expect(readFeedReading().size).toBe(0);
});
