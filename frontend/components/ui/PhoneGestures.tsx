"use client";

import { useEffect, useRef, useState } from "react";
import { phoneTap, refreshBadge } from "@/lib/phone";
import { usePathname } from "next/navigation";

type Start = { x: number; y: number; url: string; top: boolean; target: Element; axis?: "x" | "y"; scroll: number };

// Leave the OS edges, controls and horizontal scrollers to their native gestures.
function startPoint(event: TouchEvent): Start | null {
  const target = event.target;
  const touch = event.touches[0];
  if (event.touches.length !== 1 || !touch || !(target instanceof Element) ||
      touch.clientX < 28 || touch.clientX > innerWidth - 28 ||
      document.querySelector("dialog[open],[aria-modal=true]") ||
      target.closest("input,select,textarea,button,summary,pre,[contenteditable],[role=slider],canvas,.react-flow") ||
      !getSelection()?.isCollapsed || (visualViewport?.scale ?? 1) > 1) return null;
  for (let node: Element | null = target; node && node !== document.body; node = node.parentElement) {
    if (node.scrollWidth > node.clientWidth + 2 && /auto|scroll/.test(getComputedStyle(node).overflowX)) return null;
  }
  return { x: touch.clientX, y: touch.clientY, top: scrollY <= 0, scroll: scrollY, url: location.href, target };
}

export function PhoneGestures() {
  const path = usePathname();
  const [hint, setHint] = useState("");
  useEffect(() => {
    const sync = () => refreshBadge();
    window.addEventListener("threatlens:feed-reading",sync);
    window.addEventListener("storage",sync);
    sync();
    let start: Start | null = null;
    let timeout = 0;
    const reload = () => document.querySelector<HTMLButtonElement>(
      ".feed-page [data-reload-saved]:not(:disabled,[hidden] *,[inert] *)"
    );
    const dock = document.querySelector<HTMLElement>(".day-dock");
    let last = scrollY;
    let travel = 0;
    const viewport = window.visualViewport;
    function resize() {
      const keyboard = Math.max(0, innerHeight - (viewport?.height ?? innerHeight) - (viewport?.offsetTop ?? 0));
      document.documentElement.style.setProperty("--phone-keyboard", (viewport?.scale === 1 && keyboard > 90 ? keyboard : 0) + "px");
    }
    resize();
    viewport?.addEventListener("resize",resize);
    viewport?.addEventListener("scroll",resize);
    const header = document.querySelector<HTMLElement>(".day-top");
    function scroll() {
      const y = Math.max(0, scrollY);
      const delta = y - last;
      last = y;
      travel = Math.sign(travel) === Math.sign(delta) ? travel + delta : delta;
      const edge = y < 90 || y + innerHeight >= document.documentElement.scrollHeight - 24;
      if (!edge && travel > -14 && travel < 44) return;
      dock?.toggleAttribute("data-away", !edge && travel > 0);
      header?.toggleAttribute("data-away", !edge && travel > 0);
      travel = 0;
    }
    window.addEventListener("scroll",scroll,{passive:true});
    let moving: HTMLElement | null = null;
    function clear() {
      start = null;
      setHint("");
      moving?.style.removeProperty("--drag");
      moving?.removeAttribute("data-dragging");
      moving = null;
      document.documentElement.style.removeProperty("--pull");
    }
    function begin(e: TouchEvent) {
      clearTimeout(timeout);
      clear();
      start = startPoint(e);
    }
    function move(e: TouchEvent) {
      if (!start || e.touches.length !== 1) return clear();
      const dx = e.touches[0].clientX - start.x;
      const dy = e.touches[0].clientY - start.y;
      if (!start.axis && Math.max(Math.abs(dx),Math.abs(dy)) > 12)
        start.axis = Math.abs(dx) > 1.6 * Math.abs(dy) ? "x" : "y";
      const story = start.target.closest<HTMLElement>("article[data-story]");
      const back = document.querySelector<HTMLAnchorElement>("a[data-phone-back]:not([hidden] *,[inert] *)");
      const slide = Math.abs(dx) > 16 && Math.abs(dx) > 2.2 * Math.abs(dy);
      if (start.axis === "x" && slide && (story || (dx > 0 && back))) {
        moving = story ?? start.target.closest<HTMLElement>("main");
        if (matchMedia("(prefers-reduced-motion: reduce)").matches) moving = null;
        moving?.setAttribute("data-dragging","true");
        moving?.style.setProperty("--drag", Math.max(-108,Math.min(story ? 108 : innerWidth * .7,dx))+"px");
        setHint(story ? (dx > 0 ? "Mark read" : story.querySelector('.story-actions .story-save[aria-pressed=true]') ? "Remove bookmark" : "Bookmark") : back?.textContent ?? "Back");
      } else if (start.axis === "y" && start.top && dy > 34 && dy > 2 * Math.abs(dx) && scrollY <= 0 && reload()) {
        document.documentElement.style.setProperty("--pull",Math.min(1,dy/90).toString());
        setHint(dy >= 90 ? "Release to reload saved data" : "Pull to reload saved data");
      } else { setHint(""); moving?.style.removeProperty("--drag"); }
    }
    function end(e: TouchEvent) {
      const origin = start;
      clear();
      if (!origin || !origin.target.isConnected || location.href !== origin.url ||
          !getSelection()?.isCollapsed || document.querySelector("dialog[open],[aria-modal=true]")) return;
      const touch = e.changedTouches[0];
      if (!touch) return;
      const dx = touch.clientX - origin.x;
      const dy = touch.clientY - origin.y;
      if (origin.axis !== "x" && origin.top && scrollY <= 0 && dy >= 90 && dy > 2 * Math.abs(dx)) {
        const button = reload();
        if (button) {
          phoneTap();
          button.click();
          setHint("Reloading saved data…");
          timeout = window.setTimeout(clear, 900);
        }
        return;
      }
      if (origin.axis === "y" || Math.abs(origin.scroll - scrollY) > 8 || Math.abs(dx) < 72 || Math.abs(dx) < 2.2 * Math.abs(dy)) return;
      const story = origin.target.closest("article[data-story]");
      if (story) {
        if (Math.abs(dx) < 88) return;
        if (dx > 0) story.querySelector<HTMLButtonElement>("[data-mark-one]")?.click();
        else story.querySelector<HTMLButtonElement>(".story-actions .story-save")?.click();
        phoneTap();
        return;
      }
      const tabs = document.querySelector('[data-route="/dashboard"] [role=tablist]');
      if (tabs) {
        const buttons = Array.from(tabs.querySelectorAll<HTMLButtonElement>("[role=tab]"));
        const active = buttons.findIndex(button => button.getAttribute("aria-selected") === "true");
        if (active >= 0) buttons[active - Math.sign(dx)]?.click();
        return;
      }
      const back = document.querySelector<HTMLAnchorElement>("a[data-phone-back]:not([hidden] *,[inert] *)");
      if (back) {
        if (dx > 0) { phoneTap(); back.click(); }
        return;
      }
      const navigation = document.querySelector('.feed-tabs-slot nav, main .day-work-links');
      if (!navigation || document.querySelector('main input[type="checkbox"]:checked:not(dialog *,[hidden] *)')) return;
      const links = Array.from(navigation.querySelectorAll<HTMLAnchorElement>("a[href]"));
      const index = links.findIndex(link => link.getAttribute("aria-current") === "page");
      if (index >= 0) links[index - Math.sign(dx)]?.click();
    }
    document.addEventListener("touchstart", begin, { passive: true });
    document.addEventListener("touchmove", move, { passive: true });
    document.addEventListener("touchend", end, { passive: true });
    document.addEventListener("touchcancel", clear);
    return () => {
      clearTimeout(timeout);
      clear();
      window.removeEventListener("threatlens:feed-reading",sync);
      window.removeEventListener("storage",sync);
      window.removeEventListener("scroll",scroll);
      viewport?.removeEventListener("resize",resize);
      viewport?.removeEventListener("scroll",resize);
      document.documentElement.style.removeProperty("--phone-keyboard");
      dock?.removeAttribute("data-away");
      header?.removeAttribute("data-away");
      document.documentElement.style.removeProperty("--pull");
      document.removeEventListener("touchstart", begin);
      document.removeEventListener("touchmove", move);
      document.removeEventListener("touchend", end);
      document.removeEventListener("touchcancel", clear);
    };
  }, [path]);
  return hint ? <div role="status" className="phone-pull" data-pulling={hint.includes("reload")}><span aria-hidden="true">↻</span>{hint}</div> : null;
}

export function SheetGrip() {
  const grip = useRef<HTMLDivElement>(null);
  const start = useRef<number | null>(null);
  useEffect(()=>{
    const dialog = grip.current?.closest("dialog");
    const reset = () => {
      dialog?.removeAttribute("data-size");
      dialog?.style.removeProperty("translate");
      start.current = null;
    };
    dialog?.addEventListener("close",reset);
    return () => dialog?.removeEventListener("close",reset);
  },[]);
  return <div ref={grip} className="phone-grip" aria-hidden="true"
    onPointerDown={e => {
      if (!e.isPrimary || e.button !== 0) return;
      start.current = e.clientY;
      e.currentTarget.setPointerCapture(e.pointerId);
    }}
    onPointerMove={e => {
      const panel = e.currentTarget.closest("dialog");
      if (!panel || start.current === null || !e.isPrimary) return;
      const dy = e.clientY - start.current;
      const distance = dy < 0 ? Math.max(panel.dataset.size === "full" ? 0 : -18, dy * .35) : dy * .85;
      if (!matchMedia("(prefers-reduced-motion: reduce)").matches) panel.style.translate = "0 " + distance + "px";
    }}
    onPointerCancel={e => {
      start.current = null;
      e.currentTarget.closest("dialog")?.style.removeProperty("translate");
    }}
    onLostPointerCapture={e => {
      start.current = null;
      e.currentTarget.closest("dialog")?.style.removeProperty("translate");
    }}
    onPointerUp={e => {
      const panel = e.currentTarget.closest("dialog");
      if (!panel || !e.isPrimary || start.current === null) return;
      const dy = e.clientY - start.current;
      if (dy < -46) panel.dataset.size = "full";
      else if (dy >= 64 && panel.dataset.size === "full" && dy < 200) panel.dataset.size = "half";
      else if (dy >= 64) { panel.removeAttribute("data-size"); panel.close(); }
      if (Math.abs(dy) >= 64) phoneTap();
    }}
  />;
}
