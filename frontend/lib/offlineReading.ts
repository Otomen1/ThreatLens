export type OfflineStory = {id:string; title:string; summary:string; source:string; published:string};
export const offlineKey = "threatlens.offline.news.v1";
export function offlineStories(): OfflineStory[] {
  try {
    const raw: unknown = JSON.parse(localStorage.getItem(offlineKey) ?? "[]");
    if (!Array.isArray(raw)) return [];
    return raw.filter(x => x && typeof x.id === "string" && /^[\w.:-]{1,200}$/.test(x.id)
      && [x.title,x.summary,x.source,x.published].every(v=>typeof v==="string" && v.length<=1600)).slice(0,50);
  } catch { return []; }
}
export function toggleOffline({id,title,summary,source,published}:OfflineStory) {
  const old = offlineStories();
  const next = old.filter(entry=>entry.id!==id);
  const added = next.length===old.length;
  if (added) {
    if (next.length >= 50) throw new Error("Remove a saved summary before adding another.");
    next.unshift({id,title:title.slice(0,500),summary:summary.slice(0,1600),source:source.slice(0,160),published:published.slice(0,50)});
  }
  localStorage.setItem(offlineKey,JSON.stringify(next));
  return added;
}
