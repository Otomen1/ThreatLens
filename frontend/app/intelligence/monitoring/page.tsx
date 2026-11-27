import { Suspense } from "react";
import { CtiMonitor } from "@/components/cti/CtiMonitor";
import { LoadingRows } from "@/components/ui/Skeleton";

export const metadata = { title: "CTI Monitor · ThreatLens" };
export default function Page() {
  return <Suspense fallback={<div className="mx-auto max-w-6xl p-6"><LoadingRows rows={4} label="Loading CTI Monitor" /></div>}><CtiMonitor /></Suspense>;
}
