"use client";
import { useEffect, useState } from "react";
import { badgeKey, hapticKey, phoneTap, refreshBadge } from "@/lib/phone";
import { useToast } from "../ui/ToastProvider";

const sections = ["Overview", "Recent checks", "Latest stories"];
const key = "threatlens.phone.home.v1";
export function useHiddenSections() {
  const [hidden, setHidden] = useState<string[]>([]);
  useEffect(() => {
    try {
      const values: unknown = JSON.parse(localStorage.getItem(key) ?? "[]");
      if (Array.isArray(values)) setHidden(sections.filter(name => values.includes(name)));
    } catch { /* Keep all sections visible. */ }
  }, []);
  return {hidden, setHidden};
}

export function PhonePreferences() {
  const {hidden, setHidden} = useHiddenSections();
  const {notify} = useToast();
  const [options, setOptions] = useState<Record<string, boolean>>({});
  useEffect(() => {
    const settings: Record<string,boolean> = {};
    try {
      if (typeof navigator.vibrate === "function") settings[hapticKey] = localStorage.getItem(hapticKey) === "on";
      if (typeof navigator.setAppBadge === "function" && typeof navigator.clearAppBadge === "function") settings[badgeKey] = localStorage.getItem(badgeKey) === "on";
    } catch { return; }
    setOptions(settings);
  }, []);
  const failure = () => notify("Could not save this preference on this device.", "warning");
  return <section className="phone-options rounded-2xl border p-5">
    <h2 className="font-medium">On this phone</h2>
    <p className="my-2 text-sm">Choose what appears below Search on this device.</p>
    {sections.map(name => <label key={name}>{name}
      <input type="checkbox" checked={!hidden.includes(name)} onChange={e => {
        const next = e.target.checked ? hidden.filter(item => item !== name) : [...hidden, name];
        try { localStorage.setItem(key, JSON.stringify(next)); setHidden(next); } catch { failure(); }
      }} />
    </label>)}
    {Object.entries(options).map(([id,on]) => <label key={id}>
      {id === badgeKey ? "App badge for unread stories in the latest 10 when you visit News" : "Vibrate on swipe actions"}
      <input type="checkbox" checked={on} onChange={() => {
        try {
          localStorage.setItem(id, on ? "off" : "on");
          setOptions({...options, [id]: !on});
          if (id === hapticKey) phoneTap();
          else if (on) void navigator.clearAppBadge().catch(failure);
          else refreshBadge();
        } catch { failure(); }
      }}/>
    </label>)}
  </section>;
}
