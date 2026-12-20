"use client";

import { useEffect, useRef, useState } from "react";
import { usePathname } from "next/navigation";

type Start = { x: number; y: number; url: string; top: boolean; target: Element };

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
  return { x: touch.clientX, y: touch.clientY, top: scrollY <= 0, url: location.href, target };
}

export function PhoneGestures() {
  const path = usePathname();
  const [hint, setHint] = useState("");
  useEffect(() => {
    let start: Start | null = null;
    let timeout = 0;
    const reload = () => document.querySelector<HTMLButtonElement>(
      ".feed-page [data-reload-saved]:not(:disabled,[hidden] *,[inert] *)"
    );
    const clear = () => { start = null; setHint(""); };
    function begin(e: TouchEvent) {
      clearTimeout(timeout);
      clear();
      start = startPoint(e);
    }
    function move(e: TouchEvent) {
      if (!start || e.touches.length !== 1) return;
      const dy = e.touches[0].clientY - start.y;
      if (start.top && dy > 34 && scrollY <= 0 && reload()) {
        setHint(dy >= 90 ? "Release to reload saved data" : "Pull to reload saved data");
      }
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
      if (origin.top && scrollY <= 0 && dy >= 90 && dy > 2 * Math.abs(dx)) {
        const button = reload();
        if (button) {
          button.click();
          setHint("Reloading saved data…");
          timeout = window.setTimeout(clear, 900);
        }
        return;
      }
      if (Math.abs(dx) < 72 || Math.abs(dx) < 2.2 * Math.abs(dy)) return;
      const tabs = document.querySelector('[data-route="/dashboard"] [role=tablist]');
      if (tabs) {
        const buttons = Array.from(tabs.querySelectorAll<HTMLButtonElement>("[role=tab]"));
        const active = buttons.findIndex(button => button.getAttribute("aria-selected") === "true");
        if (active >= 0) buttons[active - Math.sign(dx)]?.click();
        return;
      }
      const back = document.querySelector<HTMLAnchorElement>("a[data-phone-back]:not([hidden] *,[inert] *)");
      if (back) {
        if (dx > 0) back.click();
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
      document.removeEventListener("touchstart", begin);
      document.removeEventListener("touchmove", move);
      document.removeEventListener("touchend", end);
      document.removeEventListener("touchcancel", clear);
    };
  }, [path]);
  return hint ? <div role="status" className="phone-pull">{hint}</div> : null;
}

export function SheetGrip() {
  const start = useRef<number | null>(null);
  return <div className="phone-grip" aria-hidden="true"
    onPointerDown={e => {
      if (!e.isPrimary || e.button !== 0) return;
      start.current = e.clientY;
      e.currentTarget.setPointerCapture(e.pointerId);
    }}
    onPointerMove={e => {
      const panel = e.currentTarget.closest("dialog");
      if (!panel || start.current === null || !e.isPrimary) return;
      const distance = Math.max(0, e.clientY - start.current);
      if (!matchMedia("(prefers-reduced-motion: reduce)").matches) panel.style.translate = "0 " + distance + "px";
    }}
    onLostPointerCapture={e => {
      start.current = null;
      e.currentTarget.closest("dialog")?.style.removeProperty("translate");
    }}
    onPointerUp={e => {
      if (e.isPrimary && start.current !== null && e.clientY - start.current >= 64) e.currentTarget.closest("dialog")?.close();
    }}
  />;
}
