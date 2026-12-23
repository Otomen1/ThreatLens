"use client";
import Link from "next/link";
import {useEffect,useRef} from "react";
import type {FeedItem} from "@/lib/api/threatFeed";
import {TopicArt} from "./TopicArt";
import {Coverage} from "./NewsPersonal";
import {ReadingActions} from "./ReadingActions";
import {BookmarkButton} from "./SavedFeed";
import {FeedDate} from "./FeedExperience";

export function SplitReader({item,pool,close}:{item:FeedItem;pool:FeedItem[];close:()=>void}) {
  const panel=useRef<HTMLElement>(null);
  useEffect(()=>{
    panel.current?.focus({preventScroll:true});
    const escape=(e:KeyboardEvent)=>{if(e.key==="Escape"&&!document.querySelector("dialog[open]"))close();};
    window.addEventListener("keydown",escape);
    return ()=>window.removeEventListener("keydown",escape);
  },[item.id,close]);
  const path="/threat-feed/"+encodeURIComponent(item.id);
  const url=URL.canParse(item.url)?new URL(item.url):null;
  return <aside className="split-reader" aria-label="Reading pane" ref={panel} tabIndex={-1}>
    <header><span>{item.topic.replaceAll("_"," ")} · {item.region.replaceAll("_"," ")}</span>
    <button aria-label="Close reading pane" onClick={close}>×</button></header>
    <h2>{item.title}</h2>
    <small>{item.source_name} · <FeedDate value={item.published_at} relative/></small>
    <div className="reader-art"><TopicArt item={item}/></div>
    <h3>Report summary</h3>
    <p>{item.summary || item.excerpt || "No summary supplied."}</p>
    <Coverage item={item} pool={pool} expanded/>
    <div className="flex flex-wrap gap-2">
      {url && /^https?:$/.test(url.protocol) && !url.username && !url.password &&
        <a className="feed-control feed-control-primary" target="_blank" rel="noopener noreferrer" href={url.href}>Read at publisher ↗</a>}
      <ReadingActions path={path} title={item.title} story={{id:item.id,title:item.title,source:item.source_name,summary:item.summary||item.excerpt||"",published:item.published_at}}/>
      <BookmarkButton kind="news" id={item.id} title={item.title}/>
      <Link className="feed-control" href={path}>Open full details</Link>
    </div>
  </aside>;
}
