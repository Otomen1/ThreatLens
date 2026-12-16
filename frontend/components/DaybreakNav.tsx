"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { AppearancePicker } from "./Appearance";

const icons = {
  search: "M20 20l-5-5 M17 10A7 7 0 1 1 3 10a7 7 0 1 1 14 0",
  feed: "M4 4h14v16H5q-2 0-2-2V4h1 M18 9h3v9q0 2-3 2 M7 9h7 M7 13h7 M7 16h4",
  folder: "M2 7V5h7l3 3h10v11H2z",
  tools: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  settings: "M4 7h4m4 0h8M4 17h9m4 0h3M12 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0M17 17a2 2 0 1 1-4 0 2 2 0 1 1 4 0",
  arrow: "M4 12h16m-7-7 7 7-7 7",
  list: "M8 6h13M8 12h13M8 18h13M3 6h1M3 12h1M3 18h1",
};

export function DayIcon({ name }: { name: keyof typeof icons }) {
  return <svg aria-hidden="true" width="19" height="19" viewBox="0 0 24 24" fill="none"
    stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
    <path d={icons[name]} />
  </svg>;
}

type Entry = { label: string; href: string };
type Props = {
  pathname: string;
  signedIn: boolean;
  signOut: () => void;
  workspace: Entry[];
  intelligence: Entry[];
  counts: Record<string, number>;
};

export function DaybreakNav({ pathname, signedIn, signOut, workspace, intelligence, counts }: Props) {
  const [open, setOpen] = useState<string | null>(null);
  const hover = useRef<string | null>(null);
  const closeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const bar = useRef<HTMLElement>(null);
  const tools = [...intelligence, { href: "/dashboard", label: "Dashboard" }];
  if (signedIn) tools.push({ href: "/settings", label: "Settings" });
  useEffect(() => {
    function outside(event: PointerEvent) {
      if (!bar.current?.contains(event.target as Node)) setOpen(null);
    }
    document.addEventListener("pointerdown", outside);
    return () => {
      clearTimeout(closeTimer.current);
      document.removeEventListener("pointerdown", outside);
    };
  }, []);
  function group(label: string, icon: "folder" | "tools", items: Entry[]) {
    return <div className="day-group"
      onPointerEnter={event => {
        if (event.pointerType !== "mouse") return;
        clearTimeout(closeTimer.current);
        hover.current = label;
        setOpen(label);
      }}
      onPointerLeave={event => {
        if (event.pointerType !== "mouse") return;
        hover.current = null;
        closeTimer.current = setTimeout(() => setOpen(current => current === label ? null : current), 350);
      }}>
      <button type="button" aria-expanded={open === label} data-active={items.some(x => pathname.startsWith(x.href))}
        onClick={() => {
          setOpen(open === label && hover.current !== label ? null : label);
          hover.current = null;
        }}><DayIcon name={icon} />{label}</button>
      {open === label && <div className="day-menu">
        {items.map(item => <Link key={item.href} href={item.href} aria-current={pathname.startsWith(item.href) ? "page" : undefined}>
          {item.label}<span>{counts[item.href]}</span>
        </Link>)}
        {icon === "tools" && <button type="button" onClick={() => {
          setOpen(null);
          window.dispatchEvent(new Event("threatlens:open-commands"));
        }}>Jump to a page…</button>}
      </div>}
    </div>;
  }
  return <nav ref={bar} aria-label="Primary navigation" className="app-navigation day-nav"
    onBlur={event => { if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) setOpen(null); }}
    onClick={event => { if ((event.target as Element).closest("a,select")) setOpen(null); }}
    onKeyDown={event => {
      if (event.key === "Escape" && open) {
        bar.current?.querySelector<HTMLButtonElement>('button[aria-expanded="true"]')?.focus();
        setOpen(null);
      }
    }}>
    <div className="day-bar">
      <Link href="/" className="day-logo">
        <svg aria-hidden="true" width="36" height="36" viewBox="0 0 40 40">
          <circle cx="18" cy="18" r="14" fill="none" stroke="#6746c5" strokeWidth="5" />
          <path d="M28 28l8 8" stroke="#6746c5" strokeWidth="5" strokeLinecap="round" />
          <path d="M18 7Q19 17 29 18Q19 19 18 29Q17 19 7 18Q17 17 18 7" fill="#6746c5" />
        </svg>ThreatLens
      </Link>
      <div className="day-links">
        <Link href="/" aria-current={pathname === "/" ? "page" : undefined}><DayIcon name="search" />Search</Link>
        <Link href="/threat-feed" aria-current={pathname.startsWith("/threat-feed") ? "page" : undefined}><DayIcon name="feed" />Threat Feed</Link>
        {signedIn && group("My work", "folder", workspace)}
        {group("Tools", "tools", tools)}
      </div>
      <div className="day-account">
        <AppearancePicker />
        {signedIn ? <button type="button" onClick={signOut}>Sign out</button> : <Link href="/login">Sign in</Link>}
      </div>
    </div>
  </nav>;
}
