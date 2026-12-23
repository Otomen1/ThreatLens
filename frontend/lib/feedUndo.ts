import { savedFeed,mergeFeedBookmarks } from "./feedBookmarks";
import { readFeedReading } from "./feedDisplay";

// Revert just the affected entries if another action has changed the list.
export function reversible<T>(kind:"read"|"saved",action:()=>T) {
  const key = "threatlens.feed."+kind+".v1";
  const priorRead=kind==="read"?readFeedReading():new Set<string>();
  const priorSaved=kind==="saved"?savedFeed():[];
  const before=localStorage.getItem(key);
  const value=action();
  const after=localStorage.getItem(key);
  const added=kind==="read"?[...readFeedReading()].filter(id=>!priorRead.has(id)):[];
  const remaining=kind==="saved"?savedFeed():[];
  const removed=priorSaved.filter(b=>!remaining.some(x=>x.kind===b.kind && x.id===b.id));
  function undo(){
    if(localStorage.getItem(key)!==after) {
      if(kind==="saved"){
        if(!removed.length || savedFeed().length+removed.length>500) throw new Error("Storage changed");
        mergeFeedBookmarks(removed);
        return;
      }
      const current=readFeedReading();
      if(!added.length || added.some(id=>!current.has(id))) throw new Error("Changed since action");
      for(const id of added) current.delete(id);
      const ids=Object.fromEntries(["news","vulnerability","ioc"].map(k=>[k,[...current].filter(v=>v.startsWith(k+":")).map(v=>v.slice(k.length+1))]));
      localStorage.setItem(key,JSON.stringify({version:1,ids}));
      window.dispatchEvent(new Event("threatlens:feed-reading"));
      return;
    }
    if(before===null) localStorage.removeItem(key);
    else localStorage.setItem(key,before);
    window.dispatchEvent(new Event(kind==="read"?"threatlens:feed-reading":"feed-bookmarks"));
  }
  return {value,undo};
}
