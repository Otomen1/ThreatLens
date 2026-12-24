import { ReadingListProvider } from "@/components/threat-feed/Reader";
import { InstallProvider } from "@/components/InstallApp";
import type { Metadata, Viewport } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import "./midnight-slate.css";
import "./daybreak.css";
import "./daybreak-feed.css";
import "./daybreak-layout.css";
import "./daybreak-mobile.css";
import "./phone.css";
import "./feed-reading.css";
import "./investigation-polish.css";
import "./operations.css";

import { AppNav } from "@/components/AppNav";
import { AppEnhancements } from "@/components/AppEnhancements";
import { OwnerSessionProvider, PrivateSessionBoundary } from "@/components/OwnerSessionProvider";
import { AppearanceProvider } from "@/components/Appearance";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-mono",
});

export const viewport: Viewport = { viewportFit: "cover", themeColor: "#5836b6" };

export const metadata: Metadata = {
  title: "ThreatLens",
  icons: { icon: "/app-192.png", apple: "/apple-touch-icon.png" },
  appleWebApp: { capable: true, title: "ThreatLens" },
  description:
    "AI-powered Threat Intelligence & Detection Engineering Platform. Search any indicator, technique, actor, or vulnerability.",
  openGraph: {
    title: "ThreatLens",
    description: "Search anything in threat intelligence, understand it instantly.",
    type: "website",
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className={`${inter.variable} ${jetbrainsMono.variable} font-sans bg-zinc-950 text-white antialiased`}>
        <InstallProvider><AppearanceProvider><OwnerSessionProvider>
        <AppNav />
        <ReadingListProvider><AppEnhancements><PrivateSessionBoundary>{children}</PrivateSessionBoundary></AppEnhancements></ReadingListProvider>
        </OwnerSessionProvider></AppearanceProvider></InstallProvider>
      </body>
    </html>
  );
}
