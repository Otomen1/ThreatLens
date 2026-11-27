"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { CtiPost } from "@/lib/api/cti";
import { ApiError } from "@/lib/api/client";
import { CATEGORIES, VERIFICATION } from "@/lib/cti";

export const button = "inline-flex min-h-10 items-center justify-center gap-2 rounded-lg border border-zinc-700 px-3 py-2 text-sm text-zinc-200 hover:bg-zinc-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400 disabled:cursor-not-allowed disabled:opacity-50";
export const input = "min-h-10 w-full min-w-0 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 text-base sm:text-sm text-zinc-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400";
export const panel = "rounded-xl border border-zinc-800 bg-zinc-900 p-4 sm:p-5";
export function CtiBadges({ post }: { post: CtiPost }) {
  return <div className="flex flex-wrap items-center gap-2 text-xs">
    <span className="rounded border border-zinc-700 bg-zinc-800 px-2 py-1 text-zinc-300">{CATEGORIES[post.category] ?? "Unclassified"}</span>
    <span className={`rounded border px-2 py-1 capitalize ${post.priority === "critical" ? "border-red-500/40 text-red-300" : post.priority === "high" ? "border-amber-500/40 text-amber-300" : "border-zinc-700 text-zinc-400"}`}>{post.priority}</span>
    <span className="rounded border border-zinc-700 px-2 py-1 text-zinc-300">{VERIFICATION[post.verification] ?? "Unverified claim"}</span>
    {post.malaysia_related && <span className="rounded border border-sky-500/30 px-2 py-1 text-sky-300">Malaysia mention</span>}
  </div>;
}
export function CtiError({ error, retained = false, retry }: { error: Error | null; retained?: boolean; retry?: () => void }) {
  const [canRetry, setCanRetry] = useState(true);
  useEffect(() => {
    const wait = error instanceof ApiError && error.retryAt ? error.retryAt - Date.now() : 0;
    setCanRetry(wait <= 0);
    if (wait <= 0) return;
    const timer = setTimeout(() => setCanRetry(true), wait);
    return () => clearTimeout(timer);
  }, [error]);
  if (!error) return null;
  const signIn = error instanceof ApiError && (error.status === 401 || error.status === 403);
  return <div role="alert" className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/5 p-4 text-sm text-amber-200">
    <p>{error.message}</p>{retained && <p className="text-xs">Previous saved data is still displayed.</p>}
    {signIn ? <Link href="/login" className="underline">Sign in</Link> : retry && <button type="button" className={button} disabled={!canRetry} onClick={retry}>Retry saved-data read</button>}
  </div>;
}
export function ctiFailure(error: unknown, fallback = "The change could not be confirmed. Reload saved data before trying again.") {
  return error instanceof ApiError ? error : new ApiError(fallback);
}
