"use client";

import Link from "next/link";
import { useRef, useId } from "react";
import { useAppearance } from "@/components/Appearance";
import type { Case, WorkspaceListItem } from "@/lib/api";

type PreviewProps = { kind: "case"; item: Case } | { kind: "investigation"; item: WorkspaceListItem };

export function WorkPreview({ item, kind }: PreviewProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();
  if (useAppearance() !== "daybreak") return null;
  const isCase = kind === "case";
  const text = isCase ? item.description : item.summary;
  return <>
    <button type="button" className="day-chip" aria-haspopup="dialog" aria-label={"Preview " + item.title}
      onClick={() => dialog.current?.showModal()}>Preview</button>
    <dialog ref={dialog} aria-labelledby={heading} className="work-drawer"
      onClick={event => { if (event.target === event.currentTarget) event.currentTarget.close(); }}>
      <div className="min-h-full space-y-5 p-6">
        <div className="flex items-center justify-between gap-3">
          <span className="text-sm capitalize">{kind} preview</span>
          <button className="day-chip" onClick={() => dialog.current?.close()}>Close</button>
        </div>
        <h2 className="text-2xl font-semibold">{item.title}</h2>
        <p className="text-sm capitalize">{item.status} · {isCase ? item.priority + " priority" : item.investigation_type}</p>
        <p className="whitespace-pre-line">{text || "No description saved."}</p>
        {isCase && <p>{item.linked_workspace_ids.length} linked investigations · {item.notes.length} notes</p>}
        {!!item.tags.length && <p className="text-sm">Tags · {item.tags.join(", ")}</p>}
        <p className="text-sm text-zinc-400">Updated {new Date(item.updated_at).toLocaleString()}</p>
        <Link onClick={() => dialog.current?.close()} href={`/${isCase ? "cases" : "workspace"}/${item.id}`} className="day-chip">Open {kind} →</Link>
      </div>
    </dialog>
  </>;
}
