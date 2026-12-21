"use client";

import Link from "next/link";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

const ReadingList = createContext<{ ids: string[]; titles: string[]; remember: (ids: string[], titles:string[]) => void }>({ ids: [], titles: [], remember: () => {} });

export function ReadingListProvider({ children }: {children: ReactNode}) {
  const [titles,setTitles] = useState<string[]>([]);
  const [ids, setIds] = useState<string[]>([]);
  return <ReadingList.Provider value={{ids, titles, remember: (list,labels)=>{setIds(list);setTitles(labels.slice(0,8));}}}>{children}</ReadingList.Provider>;
}
export const useReadingList = () => useContext(ReadingList);

export function ReaderControls({ id }: {id: string}) {
  const {ids,titles} = useReadingList();
  const index = ids.indexOf(id);
  const [large, setLarge] = useState(false);
  const [resume,setResume] = useState(0);
  const [progress, setProgress] = useState(0);
  useEffect(() => {
    const main = document.querySelector<HTMLElement>("main.feed-detail");
    if (!main) return;
    try { setLarge(localStorage.getItem("threatlens:reader:v1") === "large"); } catch { /* Optional preference */ }
    const key = "threatlens.reading.positions.v1";
    function positions(): [string,number][] {
      try {
        const data = JSON.parse(localStorage.getItem(key) ?? "[]");
        return Array.isArray(data) ? data.filter(v => Array.isArray(v) && typeof v[0] === "string" && Number.isFinite(v[1]) && v[1] > 0 && v[1] < 98).slice(-100) : [];
      } catch { return []; }
    }
    setResume(positions().find(v=>v[0]===id)?.[1] ?? 0);
    let seen = false;
    let percent = 0;
    function save(){
      if(!seen) return;
      try {
        const rest=positions().filter(v=>v[0]!==id);
        if(percent>4 && percent<98) rest.push([id,percent]);
        localStorage.setItem(key,JSON.stringify(rest.slice(-100)));
      } catch { /* Reading works without storage. */ }
    }
    const measure = () => {
      const distance = main.getBoundingClientRect().bottom + window.scrollY - innerHeight;
      percent=distance <= 0 ? 100 : Math.min(100, Math.round(Math.max(0,window.scrollY) / distance * 100));
      setProgress(percent);
    };
    const resize = new ResizeObserver(measure);
    resize.observe(main);
    const scroll=()=>{ measure(); if(scrollY>20){ seen=true; setResume(0); } };
    window.addEventListener("pagehide",save);
    window.addEventListener("scroll", scroll, {passive:true});
    window.addEventListener("resize", measure);
    return () => {
      resize.disconnect();
      save();
      window.removeEventListener("pagehide",save);
      window.removeEventListener("scroll", scroll);
      window.removeEventListener("resize", measure);
    };
  }, [id]);
  return <>
    {index >= 0 && <aside aria-hidden="true" inert className="phone-return-preview"><strong>News</strong>{titles.map((title,i)=><p key={i}>{title}</p>)}</aside>}
    <nav className="reader-tools" aria-label="Reading controls" data-large={large}>
    <progress value={progress} max={100} aria-label="Report reading progress" />
    {resume>0 && <button className="day-chip" onClick={()=>{
      const main=document.querySelector("main.feed-detail");
      if(main) window.scrollTo({top:Math.max(0,main.getBoundingClientRect().bottom+scrollY-innerHeight)*resume/100});
      setResume(0);
    }}>Resume at {resume}%</button>}
    {index > 0 && <Link href={"/threat-feed/" + encodeURIComponent(ids[index-1])}>← Previous</Link>}
    {index >= 0 && index < ids.length-1 && <Link href={"/threat-feed/" + encodeURIComponent(ids[index+1])}>Next →</Link>}
    <button className="day-chip" aria-pressed={large} onClick={() => {
      setLarge(!large);
      try { localStorage.setItem("threatlens:reader:v1", large ? "regular" : "large"); } catch { /* Session only */ }
    }}>Larger text</button>
  </nav></>;
}
