"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { useAppearance } from "../Appearance";

const pages = [
  ["/workspace", "Investigations", "Open a saved check without running another search."],
  ["/cases", "Cases", "Keep related investigations together without making extra copies."],
  ["/detections", "Detection rules", "Review and export rules from your saved investigations."],
];

export function WorkHeader({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const day = useAppearance() === "daybreak";
  if (!day) return <header>{children}</header>;
  return <header className="day-work">
    <h1>My work</h1>
    <p>{pages.find(([href]) => href === pathname)?.[2]}</p>
    <nav className="day-work-links" aria-label="My work">
      {pages.map(([href, name]) => <Link key={href} href={href}
        aria-current={pathname === href ? "page" : undefined}>{name}</Link>)}
    </nav>
  </header>;
}
