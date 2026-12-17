"use client";

import Link from "next/link";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

const ReadingList = createContext<{ ids: string[]; remember: (ids: string[]) => void }>({ ids: [], remember: () => {} });

export function ReadingListProvider({ children }: {children: ReactNode}) {
  const [ids, remember] = useState<string[]>([]);
  return <ReadingList.Provider value={{ids, remember}}>{children}</ReadingList.Provider>;
}
export const useReadingList = () => useContext(ReadingList);

export function ReaderControls({ id }: {id: string}) {
  const {ids} = useReadingList();
  const index = ids.indexOf(id);
  const [large, setLarge] = useState(false);
  const [progress, setProgress] = useState(0);
  useEffect(() => {
    const main = document.querySelector<HTMLElement>("main.feed-detail");
    if (!main) return;
    try { setLarge(localStorage.getItem("threatlens:reader:v1") === "large"); } catch { /* Optional preference */ }
    const measure = () => {
      const distance = main.getBoundingClientRect().bottom + window.scrollY - innerHeight;
      setProgress(distance <= 0 ? 100 : Math.min(100, Math.round(Math.max(0,window.scrollY) / distance * 100)));
    };
    const resize = new ResizeObserver(measure);
    resize.observe(main);
    window.addEventListener("scroll", measure, {passive:true});
    window.addEventListener("resize", measure);
    return () => {
      resize.disconnect();
      window.removeEventListener("scroll", measure);
      window.removeEventListener("resize", measure);
    };
  }, []);
  return <nav className="reader-tools" aria-label="Reading controls" data-large={large}>
    <progress value={progress} max={100} aria-label="Report reading progress" />
    {index > 0 && <Link href={"/threat-feed/" + encodeURIComponent(ids[index-1])}>← Previous</Link>}
    {index >= 0 && index < ids.length-1 && <Link href={"/threat-feed/" + encodeURIComponent(ids[index+1])}>Next →</Link>}
    <button className="day-chip" aria-pressed={large} onClick={() => {
      setLarge(!large);
      try { localStorage.setItem("threatlens:reader:v1", large ? "regular" : "large"); } catch { /* Session only */ }
    }}>Larger text</button>
  </nav>;
}
