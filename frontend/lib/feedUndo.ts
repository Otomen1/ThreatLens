// Restore exactly the previous state, including records displaced at the 500-item limit.
// Never overwrite newer changes made in another tab.
export function reversible<T>(kind:"read"|"saved",action:()=>T) {
  const key = "threatlens.feed."+kind+".v1";
  const before=localStorage.getItem(key);
  const value=action();
  const after=localStorage.getItem(key);
  function undo(){
    if(localStorage.getItem(key)!==after) throw new Error("Changed since action");
    if(before===null) localStorage.removeItem(key);
    else localStorage.setItem(key,before);
    window.dispatchEvent(new Event(kind==="read"?"threatlens:feed-reading":"feed-bookmarks"));
  }
  return {value,undo};
}
