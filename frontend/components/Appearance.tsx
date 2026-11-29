"use client";

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

type Appearance = "classic" | "midnight-slate";
const key = "threatlens:appearance:v1";
const AppearanceContext = createContext<Appearance>("classic");
const SetAppearanceContext = createContext<(value: Appearance) => void>(() => undefined);
const labels = { classic: "Classic", "midnight-slate": "Midnight Slate" } as const;

export function useAppearance() {
  return useContext(AppearanceContext);
}

export function AppearanceProvider({ children }: { children: ReactNode }) {
  const [appearance, setAppearance] = useState<Appearance>("classic");
  useEffect(() => {
    try {
      if (localStorage.getItem(key) === "midnight-slate") setAppearance("midnight-slate");
    } catch { /* Storage can be unavailable in private contexts. */ }
    const sync = (event: StorageEvent) => {
      if (event.key === key || event.key === null) {
        setAppearance(event.newValue === "midnight-slate" ? "midnight-slate" : "classic");
      }
    };
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, []);

  function saveAppearance(next: Appearance) {
    setAppearance(next);
    try { localStorage.setItem(key, next); } catch { /* Keep the in-memory choice. */ }
  }

  return <AppearanceContext.Provider value={appearance}>
    <SetAppearanceContext.Provider value={saveAppearance}>
      <div data-appearance={appearance} className="appearance-shell">{children}</div>
    </SetAppearanceContext.Provider>
  </AppearanceContext.Provider>;
}

export function AppearancePicker() {
  const appearance = useAppearance();
  const saveAppearance = useContext(SetAppearanceContext);
  return <div className="appearance-tools">
        <label className="sr-only" htmlFor="threatlens-appearance">Appearance</label>
        <select id="threatlens-appearance" value={appearance} onChange={(event) => {
          const next = event.target.value === "midnight-slate" ? "midnight-slate" : "classic";
          saveAppearance(next);
        }}>
          {Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </div>
}
