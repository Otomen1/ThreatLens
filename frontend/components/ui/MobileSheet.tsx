"use client";

import { useEffect, useId, useRef, type ReactNode } from "react";
export { useMobileDaybreak } from "../Appearance";
import { SheetGrip } from "./PhoneGestures";
import { DayIcon } from "../DaybreakNav";

/** Native modality keeps background controls inert and restores trigger focus. */
export function MobileSheet({ title, label, trigger, children, className = "", focusSearch = false, hold = false }: {
  title: string; label?: string; trigger: ReactNode; children: ReactNode; className?: string; focusSearch?: boolean; hold?: boolean;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const id = useId();
  const timer = useRef<number | undefined>(undefined);
  function cancel() { clearTimeout(timer.current); }
  useEffect(() => () => clearTimeout(timer.current), []);
  return <>
    <button type="button" aria-label={label ?? title} aria-haspopup="dialog" aria-controls={id}
      onPointerDown={hold ? event => {
        if (event.pointerType === "touch" && event.isPrimary) {
          cancel();
          timer.current = window.setTimeout(() => dialog.current?.showModal(), 480);
        }
      } : undefined}
      onPointerCancel={cancel} onPointerLeave={cancel} onPointerUp={cancel} onPointerMove={e => { if (Math.abs(e.movementX) + Math.abs(e.movementY) > 4) cancel(); }}
      className={"mobile-open " + className} onClick={() => {
        dialog.current?.showModal();
        if (focusSearch) dialog.current?.querySelector("input")?.focus();
      }}>{trigger}</button>
    <dialog id={id} aria-label={title} ref={dialog} className="mobile-panel"
      onClick={event => { if (event.target === event.currentTarget) dialog.current?.close(); }}>
      <div className="mobile-panel-body">
        <SheetGrip />
        <div className="mobile-panel-title"><h2>{title}</h2>
          <button type="button" aria-label="Close panel" onClick={() => dialog.current?.close()}><DayIcon name="close"/></button>
        </div>
        {children}
        {!focusSearch && <button type="button" className="mobile-done" onClick={() => dialog.current?.close()}>Done</button>}
      </div>
    </dialog>
  </>;
}
