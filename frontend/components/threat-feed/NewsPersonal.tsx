"use client";

import {useRef,useState} from "react";
import Link from "next/link";
import { SheetGrip } from "../ui/PhoneGestures";
import { useToast } from "../ui/ToastProvider";
import { NEWS_REGIONS, NEWS_REGION_DETAILS, NEWS_TOPICS } from "@/lib/newsFeed";
import { coverage, extraTopics, interestKey } from "@/lib/newsInterests";
import type {FeedItem,FeedSourceOption} from "@/lib/api/threatFeed";

export function Interests({active,select,values,save,sources}:{
  active:boolean; select:(active:boolean)=>void; values:string[]; save:(x:string[])=>void; sources:FeedSourceOption[];
}) {
  const modal=useRef<HTMLDialogElement>(null);
  const [draft,setDraft]=useState<string[]>([]);
  const {notify}=useToast();
  function edit(){ setDraft(values); modal.current?.showModal(); }
  function choice(key:string,label:string) {
    const on=draft.includes(key);
    return <button key={key} type="button" aria-pressed={on} onClick={()=>setDraft(on?draft.filter(v=>v!==key):[...draft,key])}>{on && <span aria-hidden>✓ </span>}{label}</button>;
  }
  return <div className="interest-bar">
    <button aria-pressed={!active} onClick={()=>select(false)}>Latest</button>
    <button aria-pressed={active} onClick={()=>values.length?select(true):edit()}>For you</button>
    <button aria-haspopup="dialog" onClick={edit}>Interests</button>
    <dialog className="interest-panel mobile-panel" ref={modal} aria-labelledby="interest-title" onClick={e=>{if(e.target===modal.current) modal.current.close();}}>
      <div className="mobile-panel-body">
        <SheetGrip/>
        <button className="float-right" aria-label="Close interests" onClick={()=>modal.current?.close()}>✕</button>
        <h2 id="interest-title">Your interests</h2>
        <p>Rank up to 30 recent stories and show the top ten. All stories remain in Latest.</p>
        <fieldset><legend>Regions</legend>{NEWS_REGIONS.map(key=>choice(key,NEWS_REGION_DETAILS[key].label))}</fieldset>
        <fieldset><legend>Topics</legend>{NEWS_TOPICS.map(key=>choice(key,key.replaceAll("_"," ")))}</fieldset>
        <fieldset><legend>Vulnerability mentions</legend>{extraTopics.map((key,i)=>choice(key,["CVEs","Zero-days","Known exploited"][i]))}</fieldset>
        <fieldset><legend>Sources</legend>{sources.map(s=>choice("source:"+s.id,s.name))}</fieldset>
        <p>Saved on this device only.</p>
        <footer><button onClick={()=>setDraft([])}>Reset</button>
          <button onClick={()=>{
            try { localStorage.setItem(interestKey,JSON.stringify(draft)); }
            catch {notify("Storage unavailable. Interests apply to this view only.","warning");}
            save(draft); select(!!draft.length); modal.current?.close();
          }}>Save interests</button></footer>
      </div>
    </dialog>
  </div>;
}

export function Coverage({item,pool,expanded=false}:{expanded?:boolean;item:FeedItem;pool:FeedItem[]}) {
  const matches=coverage(item,pool);
  if(!matches.length) return null;
  return <details open={expanded||undefined} className="story-links">
    <summary>{expanded && "Related coverage · "}{1+new Set(matches.map(m=>m.other.source_id)).size} sources</summary>
    <p>Shared references alone don’t establish a common campaign.</p>
    {matches.map(({other,reason})=><Link key={other.id} href={"/threat-feed/"+encodeURIComponent(other.id)}>
      <b>{other.source_name} · {reason}</b><br/>{other.title}
    </Link>)}
  </details>;
}
