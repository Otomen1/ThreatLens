"use client";

import { AppUpdates } from "./AppUpdates";
import { OfflineLibrary } from "./threat-feed/ReadingActions";
import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

type InstallEvent = Event & {
  prompt(): Promise<void>;
  userChoice: Promise<{ outcome: "accepted" | "dismissed" }>;
};

const InstallContext = createContext<{ prompt: InstallEvent | null; standalone: boolean }>({
  prompt: null, standalone: false,
});

export function InstallProvider({ children }: { children: ReactNode }) {
  const [prompt, setPrompt] = useState<InstallEvent | null>(null);
  const [standalone, setStandalone] = useState(false);
  useEffect(() => {
    const mode = matchMedia("(display-mode: standalone)");
    const update = () => setStandalone(mode.matches || Boolean((navigator as Navigator & { standalone?: boolean }).standalone));
    const available = (event: Event) => setPrompt(event as InstallEvent);
    const installed = () => { setPrompt(null); setStandalone(true); };
    update();
    mode.addEventListener("change", update);
    window.addEventListener("beforeinstallprompt", available);
    window.addEventListener("appinstalled", installed);
    if (process.env.NODE_ENV === "production" && "serviceWorker" in navigator) {
      void navigator.serviceWorker.register("/sw.js", { updateViaCache: "none" }).catch(() => {
        // Browser policy may disable workers. Online use remains available.
      });
    }
    return () => {
      mode.removeEventListener("change", update);
      window.removeEventListener("beforeinstallprompt", available);
      window.removeEventListener("appinstalled", installed);
    };
  }, []);
  return <InstallContext.Provider value={{ prompt, standalone }}>{children}{standalone && <AppUpdates />}</InstallContext.Provider>;
}

export function InstallApp() {
  const { prompt, standalone } = useContext(InstallContext);
  const [used, setUsed] = useState<InstallEvent | null>(null);
  const [notice, setNotice] = useState("");
  async function install(event: InstallEvent) {
    setUsed(event);
    try {
      await event.prompt();
      setNotice((await event.userChoice).outcome === "accepted" ? "Installation requested." : "Installation cancelled.");
    } catch {
      setNotice("Use your browser’s install menu to try again.");
    }
  }
  return <section id="install" className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900 p-5">
    <h2 className="font-medium">ThreatLens app</h2>
    <p className="text-sm text-zinc-400">Open ThreatLens in its own window. Live checks and saved investigations require an internet connection.</p>
    <OfflineLibrary />
    {standalone ? <p role="status">Installed app</p> : <>
      {prompt && prompt !== used && <button type="button" className="rounded-lg bg-violet-700 px-4 py-2 text-sm font-medium text-white" onClick={() => install(prompt)}>Install ThreatLens</button>}
      <p className="text-sm text-zinc-400">Use Install app in your browser menu when available. On iPhone or iPad, open Safari and choose Share → Add to Home Screen.</p>
      {notice && <p role="status" className="text-sm">{notice}</p>}
    </>}
  </section>;
}
