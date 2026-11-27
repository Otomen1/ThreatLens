import { Suspense } from "react";
import { notFound } from "next/navigation";
import { ctiPostId } from "@/lib/cti";
import { CtiPostDetail } from "@/components/cti/CtiPostDetail";
import { LoadingRows } from "@/components/ui/Skeleton";

export const metadata = { title: "CTI report · ThreatLens" };
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id: parameter } = await params;
  const id = ctiPostId(parameter);
  if (!id) notFound();
  return <Suspense fallback={<div className="mx-auto max-w-6xl p-6"><LoadingRows rows={3} label="Loading CTI report" /></div>}><CtiPostDetail id={id} /></Suspense>;
}
