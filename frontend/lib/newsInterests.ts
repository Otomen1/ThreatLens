import type { FeedItem } from "./api/threatFeed";
import { NEWS_REGIONS, NEWS_TOPICS, validNewsSource } from "./newsFeed";

export const interestKey = "threatlens.news.interests.v1";
export const extraTopics = ["cve","zero_day","known_exploited"];
export function readInterests(): string[] {
  try {
    const data:unknown = JSON.parse(localStorage.getItem(interestKey) ?? "[]");
    const allowed:string[] = [...NEWS_REGIONS,...NEWS_TOPICS,...extraTopics];
    return Array.isArray(data) ? [...new Set(data.filter((x):x is string=>typeof x==="string" &&
      (allowed.includes(x) || (x.startsWith("source:") && !!validNewsSource(x.slice(7))))))].slice(0,80) : [];
  } catch { return []; }
}
function refs(item:FeedItem) {
  const text = [item.title,item.excerpt,item.summary].join(" ");
  const ids = new Set(text.toUpperCase().match(/\bCVE-\d{4}-\d{4,}\b/g) ?? []);
  for(const entry of Array.isArray(item.entities) ? item.entities : []) {
    const value = entry?.normalized_value;
    if(typeof value==="string" && /^(?:CVE-\d{4}-\d{4,}|[a-f0-9]{64})$/i.test(value)) ids.add(value.toUpperCase());
  }
  return ids;
}
export function personalize(items:FeedItem[], interests:string[]) {
  const chosen=new Set(interests);
  return items.map(item=>{
    const tags=[item.region,item.topic,"source:"+item.source_id];
    if([...refs(item)].some(id=>id.startsWith("CVE-"))) tags.push("cve");
    if(/\bzero[- ]day\b/i.test([item.title,item.excerpt].join(" "))) tags.push("zero_day");
    if(item.source_id==="cisa_kev" || /\bknown exploited vulnerabilities\b/i.test(item.title)) tags.push("known_exploited");
    return {item,score:tags.filter(t=>chosen.has(t)).length};
  }).sort((a,b)=>b.score-a.score).map(x=>x.item);
}

function articleKey(raw:string) {
  try {
    const url=new URL(raw);
    if(!/^https?:$/.test(url.protocol)||url.username||url.password) return "";
    for(const key of [...url.searchParams.keys()]) if(/^utm_|^(fbclid|gclid)$/i.test(key)) url.searchParams.delete(key);
    if(url.pathname==="/"&&!url.search) return "";
    return url.href;
  } catch {return "";}
}

// Direct comparisons only. A shared CVE is related coverage, never a campaign verdict.
export function coverage(item:FeedItem, pool:FeedItem[]) {
  const own=refs(item);
  const key=articleKey(item.url);
  return pool.flatMap(other=>{
    if(item.source_id===other.source_id || item.id===other.id) return [];
    const match=[...refs(other)].find(id=>own.has(id));
    const reason=match || (key && key===articleKey(other.url) ? "Same source link" : "");
    return reason ? [{other,reason}] : [];
  });
}
