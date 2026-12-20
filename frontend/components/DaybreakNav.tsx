"use client";

import Link from "next/link";
import { useEffect, useRef } from "react";
import { PhoneGestures, SheetGrip } from "./ui/PhoneGestures";
import { SystemStatus } from "./SystemStatus";
import { AppearancePicker, ToneToggle, useMobileDaybreak } from "./Appearance";

const icons = {
  search: "M20 20l-5-5M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0",
  feed: "M4 4h14v16H5q-2 0-2-2V4h1 M18 9h3v9q0 2-3 2 M7 9h7 M7 13h7 M7 16h4",
  folder: "M2 7V5h7l3 3h10v11H2z",
  settings: "M4 7h4m4 0h8M4 17h9m4 0h3M12 7a2 2 0 1 1-4 0 2 2 0 1 1 4 0M17 17a2 2 0 1 1-4 0 2 2 0 1 1 4 0",
  arrow: "M4 12h16m-7-7 7 7-7 7",
  list: "M8 6h13M8 12h13M8 18h13M3 6h1M3 12h1M3 18h1",
  case: "M3 7h18v13H3zM8 7V4h8v3M3 11l9 3 9-3M12 12v4",
  shield: "M12 3l8 3v6q-1 6-8 10-7-4-8-10V6zM8 12l3 3 5-6",
  grid: "M3 3h7v7H3z M14 3h7v7h-7z M14 14h7v7h-7z M3 14h7v7H3z",
  user: "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-2q0-5 8-5t8 5v2",
  globe: "M22 12a10 10 0 1 0-20 0 10 10 0 1 0 20 0M2 12h20M12 2q-9 10 0 20 9-10 0-20",
  cti: "M3 12h4l3-8 4 16 3-8h4",
  moon: "M21 14A9.4 9.4 0 0 1 10 3 9.3 9.3 0 1 0 21 14",
  save: "M6 3h12v18l-6-4-6 4z",
  more: "M3 6h18M3 12h18M3 18h18",
  right: "M9 5l7 7-7 7",
  down: "M5 9l7 7 7-7",
  refresh: "M20 10a8 8 0 0 0-15-2l-2 2m0-5v5h5M4 14a8 8 0 0 0 15 2l2-2m0 5v-5h-5",
  close: "M6 6l12 12M6 18L18 6",
  clock: "M21 12a9 9 0 1 0-18 0 9 9 0 1 0 18 0M12 7v5l3 2",
  chain: "M9 15l6-6M10 7l2-2a5 5 0 0 1 7 7l-2 2M14 17l-2 2a5 5 0 0 1-7-7l2-2",
  plus: "M12 4v16M4 12h16",
  bolt: "M14 2L4 14h7l-1 8 10-13h-7z",
  chart: "M4 20V10M12 20V4M20 20v-7",
  sun: "M17 12a5 5 0 1 0-10 0 5 5 0 1 0 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2",
  tools: "M3 3h7v7H3z M14 3h7v7h-7z M14 14h7v7h-7z M3 14h7v7H3z",
};
type Icon = keyof typeof icons;

export function DayIcon({name}: {name: Icon}) {
  return <svg aria-hidden="true" width="19" height="19" viewBox="0 0 24 24" fill="none"
    stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
    <path d={icons[name]} />
  </svg>;
}

type Entry = { href: string; label: string };
const symbols: Record<string, Icon> = {
  "/":"search", "/threat-feed":"feed", "/intelligence/monitoring":"cti", "/workspace":"folder",
  "/cases":"case", "/detections":"shield", "/identity":"user", "/exposure":"globe",
  "/correlation":"chain", "/dashboard":"grid", "/login":"user", "/settings":"settings",
};

type Props = {
  pathname: string;
  signedIn: boolean;
  signOut: () => void;
  workspace: Entry[];
  intelligence: Entry[];
  counts: Record<string, number>;
};

export function DaybreakNav({ pathname, signedIn, signOut, workspace, intelligence, counts }: Props) {
  const mobile = useMobileDaybreak();
  const menu = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const desktop = matchMedia("(min-width: 761px)");
    const close = () => { if (desktop.matches) menu.current?.close(); };
    desktop.addEventListener("change", close);
    return () => desktop.removeEventListener("change", close);
  }, []);
  const search = {href:"/",label:"Search"};
  const feed = {href:"/threat-feed",label:"Threat Feed"};
  const monitor = intelligence.find(item => item.href === "/intelligence/monitoring");
  const explore = [search, feed, ...(monitor && signedIn ? [monitor] : [])];
  const tools = [...intelligence.filter(item => item !== monitor), {href:"/dashboard",label:"Dashboard"}];
  const settings = {href:"/settings",label:"Settings"};
  const active = (href: string) => pathname === href || pathname.startsWith(href + "/");
  const current = [...explore, ...workspace, ...tools, settings].find(item => active(item.href));
  const logo = <Link href="/" className="day-logo">
    <svg aria-hidden width="32" height="32" viewBox="0 0 40 40" fill="none" stroke="currentColor">
      <circle cx="17" cy="17" r="14" strokeWidth="5" />
      <path d="M27 27l10 10M11 17h12M17 11v12" strokeWidth="4" strokeLinecap="round" />
    </svg>ThreatLens
  </Link>;

  function navLink({href,label}: Entry) {
    return <Link key={href} href={href} onClick={() => menu.current?.close()}
      aria-current={active(href) ? "page" : undefined}
      data-section={label === "Work" && workspace.some(item => active(item.href)) || undefined}>
      <DayIcon name={symbols[href]} />{label}
      {counts[href] != null && <span className="rail-count">{counts[href]}</span>}
    </Link>;
  }
  function jump() {
    menu.current?.close();
    window.dispatchEvent(new Event("threatlens:open-commands"));
  }
  const links = <>
    <small>Explore</small>{explore.map(navLink)}
    {signedIn && <><small>My work</small>{workspace.map(navLink)}</>}
    <small>Tools</small>{tools.map(navLink)}
    <div className="rail-foot">
      {signedIn && navLink(settings)}
      {signedIn ? <button type="button" onClick={() => {menu.current?.close(); signOut();}}><DayIcon name="user"/>Sign out</button>
        : navLink({href:"/login",label:"Sign in"})}
    </div>
  </>;
  return <>
    {mobile && <PhoneGestures key={pathname} />}
    <nav aria-label="Primary navigation" className="day-rail">{logo}{links}</nav>
    <header className="app-navigation day-top" data-home={pathname === "/"} data-root={["/workspace", "/cases", "/detections", "/dashboard", "/intelligence/monitoring", "/settings", "/login"].includes(pathname)}>
      {logo}
      <div className="day-crumb">ThreatLens <DayIcon name="right" /><b>{current?.label ?? "Sign in"}</b></div>
      <SystemStatus />
      <button className="day-jump" type="button" onClick={jump}><DayIcon name="search" />Jump to… <kbd>Ctrl K</kbd></button>
      {!mobile && <><AppearancePicker /><ToneToggle /></>}
      <button className="mobile-profile" type="button" aria-haspopup="dialog" aria-label="Account and appearance" onClick={() => menu.current?.showModal()}><DayIcon name="user" /></button>
      {signedIn ? <Link className="day-gear" aria-label="Settings shortcut" href="/settings"><DayIcon name="settings" /></Link>
        : <Link href="/login" className="day-login">Sign in</Link>}
    </header>
    <nav aria-label="Mobile navigation" className="day-dock">
      {navLink(search)}{navLink({...feed,label:"Feed"})}
      {signedIn && navLink({href:"/workspace",label:"Work"})}
      {signedIn && monitor && navLink({...monitor,label:"Monitor"})}
      <button type="button" aria-haspopup="dialog" onClick={() => menu.current?.showModal()}>{mobile ? <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true">{[4,12,20].map(x => <circle key={x} cx={x} cy="12" r="2" fill="currentColor"/>)}</svg> : <DayIcon name="grid"/>}More</button>
    </nav>
    <dialog ref={menu} className="day-sheet" aria-label="All destinations" onClick={event => {
      if (event.target === event.currentTarget && event.clientY < event.currentTarget.getBoundingClientRect().top) menu.current?.close();
    }}>
      <SheetGrip />
      <div className="flex justify-between">
        <button type="button" onClick={jump}><DayIcon name="search"/>Jump to…</button>
        <button type="button" aria-label="Close navigation" onClick={() => menu.current?.close()}><DayIcon name="close"/></button>
      </div>
      {mobile && <div className="mobile-preferences"><span>Appearance</span><AppearancePicker /><ToneToggle /></div>}
      {links}
    </dialog>
  </>;
}
