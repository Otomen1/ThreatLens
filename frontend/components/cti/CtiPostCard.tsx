"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { updateCtiPost, type CtiPost } from "@/lib/api/cti";
import { CTI_PATH, ctiTime } from "@/lib/cti";
import { useToast } from "@/components/ui/ToastProvider";
import { button, CtiBadges, CtiError, ctiFailure } from "./shared";

export function CtiPostCard({ post, back, onChange }: { post: CtiPost; back: string; onChange: (post: CtiPost) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const pending = useRef<AbortController | null>(null);
  const { notify } = useToast();
  useEffect(() => () => pending.current?.abort(), []);
  async function update(kind: "is_read" | "is_bookmarked") {
    const controller = new AbortController(); pending.current = controller;
    setBusy(true); setError(null);
    try {
      const result = await updateCtiPost(post.id, { [kind]: !post[kind] }, controller.signal);
      if (!controller.signal.aborted) { onChange(result); notify(kind === "is_bookmarked" ? result.is_bookmarked ? "Report bookmarked." : "Bookmark removed." : result.is_read ? "Report marked read." : "Report marked unread."); }
    } catch (cause) { if (!controller.signal.aborted) setError(ctiFailure(cause)); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  const href = `${CTI_PATH}/posts/${encodeURIComponent(post.id)}?back=${encodeURIComponent(back)}`;
  return <article className="space-y-3 border-b border-zinc-800 py-5 [content-visibility:auto] [contain-intrinsic-size:auto_260px]">
    <CtiBadges post={post} />
    <Link href={href} className="block break-words text-sm font-medium leading-relaxed text-zinc-100 hover:text-sky-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400">{post.text.slice(0, 180)}{post.text.length > 180 ? "…" : ""}</Link>
    <p className="text-xs text-zinc-400">@{post.username} · {ctiTime(post.published_at)} · {post.is_read ? "Read" : "Unread"}</p>
    {post.text.length > 180 && <p className="break-words text-sm text-zinc-400">{post.text.slice(180, 420)}{post.text.length > 420 ? "…" : ""}</p>}
    <div className="flex flex-wrap gap-2"><Link className={button} href={href}>View details</Link><button type="button" className={button} aria-pressed={post.is_bookmarked} disabled={busy} onClick={() => void update("is_bookmarked")}>{post.is_bookmarked ? "Bookmarked" : "Bookmark"}</button><button type="button" className={button} disabled={busy} onClick={() => void update("is_read")}>{post.is_read ? "Mark unread" : "Mark read"}</button></div>
    <CtiError error={error} />
  </article>;
}
