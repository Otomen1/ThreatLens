"use client";

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

type Appearance = keyof typeof labels;
const key = "threatlens:appearance:v1";
type Tone = "light" | "dark" | "system";
const toneKey = "threatlens:daybreak-tone:v1";
const parseTone = (value: string | null): Tone => value === "dark" || value === "system" ? value : "light";
const ToneContext = createContext<{ tone: Tone; save: (value: Tone) => void }>({ tone: "light", save: () => {} });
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
  const [tone, setTone] = useState<Tone>("light");
  function save(value: Tone) {
    setTone(value);
    try { localStorage.setItem(toneKey, value); } catch { /* Session only */ }
  }
  const [appearance, setAppearance] = useState<Appearance>("classic");
  useEffect(() => {
    try {
      setTone(parseTone(localStorage.getItem(toneKey)));
      setAppearance(parseAppearance(localStorage.getItem(key)));
    } catch { /* Storage can be unavailable in private contexts. */ }
    const sync = (event: StorageEvent) => {
      if (event.key === toneKey || event.key === null) setTone(parseTone(event.newValue));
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
      <ToneContext.Provider value={{tone, save}}>
        <div data-appearance={appearance} data-tone={tone} className="appearance-shell">{children}</div>
      </ToneContext.Provider>
    </SetAppearanceContext.Provider>
  </AppearanceContext.Provider>;
}

export function AppearancePicker({ settings = false }: { settings?: boolean }) {
  const appearance = useAppearance();
  const {tone, save} = useContext(ToneContext);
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
        {settings && appearance === "daybreak" && <label className="flex items-center gap-2 text-sm">
          Daybreak mode
          <select value={tone} onChange={event => save(parseTone(event.target.value))}>
            <option value="light">Light</option><option value="dark">Dark</option><option value="system">Follow system</option>
          </select>
        </label>}
      </div>
}
