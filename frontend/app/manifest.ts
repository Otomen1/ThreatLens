import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    id: "/",
    name: "ThreatLens",
    short_name: "ThreatLens",
    description: "Check indicators, read security news and review investigations.",
    start_url: "/",
    scope: "/",
    display: "standalone",
    theme_color: "#5836b6",
    background_color: "#f3f3fb",
    icons: [
      { src: "/app-192.png", sizes: "192x192", type: "image/png" },
      { src: "/app-512.png", sizes: "512x512", type: "image/png" },
      { src: "/maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
    shortcuts: [
      { name: "Search", url: "/" },
      { name: "Threat Feed", url: "/threat-feed" },
      { name: "Investigations", url: "/workspace" },
    ],
  };
}
