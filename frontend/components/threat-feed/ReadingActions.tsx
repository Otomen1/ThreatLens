"use client";
import { useEffect, useState } from "react";
import { useToast } from "../ui/ToastProvider";
import { offlineKey, offlineStories, toggleOffline, type OfflineStory } from "@/lib/offlineReading";

export function ReadingActions({title,story,path}:{title:string;path?:string;story?:OfflineStory}) {
  const {notify}=useToast();
  const [saved,setSaved]=useState(false);
  const id=story?.id;
  useEffect(()=>{ if(id) setSaved(offlineStories().some(s=>s.id===id)); },[id]);
  async function share(){
    const url=location.origin+(path??location.pathname);
    try {
      if(navigator.share) await navigator.share({title,url});
      else {await navigator.clipboard.writeText(url);notify("Public link copied.");}
    } catch(e) {
      if (!(e instanceof DOMException && e.name==="AbortError")) notify("Sharing unavailable. Copy the address from your browser.","warning");
    }
  }
  return <>
    <button type="button" className="feed-control" onClick={share}>Share</button>
    {story && <button type="button" className="feed-control" aria-pressed={saved} onClick={()=>{
      try {
        const added=toggleOffline(story);
        setSaved(added);
        notify(added?"Public summary kept on this device. Open the app offline to read it.":"Offline copy removed.");
      } catch {notify("Could not change offline copies. Check browser storage or the 50-summary limit.","error");}
    }}>{saved?"Remove offline copy":"Keep summary offline"}</button>}
  </>;
}

export function OfflineLibrary(){
  const {notify}=useToast();
  const [items,setItems]=useState<OfflineStory[]>([]);
  useEffect(()=>{setItems(offlineStories());},[]);
  return <details>
    <summary>Offline summaries ({items.length}/50)</summary>
    <p className="my-3 text-sm">Keep a public news summary from its article page. Copies stay in this browser until removed, separate from bookmarks and backups.</p>
    {items.map(item=><details key={item.id} className="my-3">
      <summary>{item.title}</summary>
      <small>{item.source} · {item.published.slice(0,10)}</small>
      <p className="my-2">{item.summary}</p>
      <button className="feed-control" onClick={()=>{
        try {localStorage.setItem(offlineKey,JSON.stringify(offlineStories().filter(x=>x.id!==item.id)));setItems(offlineStories());}
        catch {notify("Could not remove this offline copy.","error");}
      }}>Remove offline copy</button>
    </details>)}
  </details>;
}
