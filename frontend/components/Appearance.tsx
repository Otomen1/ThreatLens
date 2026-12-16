"use client";

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

type Appearance = keyof typeof labels;
const key = "threatlens:appearance:v1";
const AppearanceContext = createContext<Appearance>("classic");
const SetAppearanceContext = createContext<(value: Appearance) => void>(() => undefined);
const labels = { classic: "Classic", "midnight-slate": "Midnight Slate", daybreak: "Daybreak" } as const;

function parseAppearance(value: string | null): Appearance {
  return value === "daybreak" || value === "midnight-slate" ? value : "classic";
}

export function useAppearance() {
  return useContext(AppearanceContext);
}

export function AppearanceProvider({ children }: { children: ReactNode }) {
  const [appearance, setAppearance] = useState<Appearance>("classic");
  useEffect(() => {
    try {
      setAppearance(parseAppearance(localStorage.getItem(key)));
    } catch { /* Storage can be unavailable in private contexts. */ }
    const sync = (event: StorageEvent) => {
      if (event.key === key || event.key === null) {
        setAppearance(parseAppearance(event.newValue));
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

export function AppearancePicker({ settings = false }: { settings?: boolean }) {
  const appearance = useAppearance();
  const saveAppearance = useContext(SetAppearanceContext);
  const id = settings ? "settings-appearance" : "threatlens-appearance";
  return <div className="appearance-tools">
        <label className="sr-only" htmlFor={id}>{settings ? "Default interface" : "Appearance"}</label>
        <select id={id} value={appearance} onChange={(event) => {
          const next = parseAppearance(event.target.value);
          saveAppearance(next);
        }}>
          {Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </div>
}
