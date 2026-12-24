"use client";
import { useEffect, useState } from "react";

export function AppUpdates() {
  const [available,setAvailable]=useState(false);
  const [deferred,setDeferred]=useState(false);
  useEffect(()=>{
    if (!("serviceWorker" in navigator)) return;
    let lastCheck=0;
    let watched: ServiceWorkerRegistration | undefined;
    const controller=new AbortController();
    async function check(){
      if(document.hidden || Date.now()-lastCheck<900000) return;
      lastCheck=Date.now();
      try {
        const registration=await navigator.serviceWorker.ready;
        if(controller.signal.aborted) return;
        const inspect=()=>{ if(registration.waiting && !controller.signal.aborted) setAvailable(true); };
        inspect();
        if (watched !== registration) {
          watched = registration;
          const watch = () => registration.installing?.addEventListener("statechange",inspect,{signal:controller.signal});
          registration.addEventListener("updatefound",watch,{signal:controller.signal});
          watch();
        }
        void registration.update().catch(()=>{});
        const response=await fetch("/app-version",{cache:"no-store",signal:controller.signal});
        if(!response.ok) return;
        const {version}=await response.json();
        if(typeof version==="string" && version && version!==process.env.NEXT_PUBLIC_APP_REVISION) setAvailable(true);
      } catch { /* Keep the current version available offline. */ }
    }
    const reconnect = () => { lastCheck = 0; void check(); };
    window.addEventListener("online",reconnect);
    void check();
    document.addEventListener("visibilitychange",check);
    return ()=>{controller.abort();window.removeEventListener("online",reconnect);document.removeEventListener("visibilitychange",check);};
  },[]);
  async function update(){
    const registration=await navigator.serviceWorker.getRegistration().catch(()=>undefined);
    if(!registration?.waiting){location.reload();return;}
    navigator.serviceWorker.addEventListener("controllerchange",()=>location.reload(),{once:true});
    registration.waiting.postMessage("ACTIVATE_UPDATE");
  }
  useEffect(() => {
    if (!deferred) return;
    const timer = window.setTimeout(() => setDeferred(false), 3600000);
    return () => clearTimeout(timer);
  }, [deferred]);
  if(!available || deferred) return null;
  return <aside className="app-update" aria-label="App update">
    <strong>App update ready</strong>
    <small>Save your work before reloading.</small>
    <button onClick={()=>setDeferred(true)}>Later</button>
    <button onClick={()=>void update()}>Update & reload</button>
  </aside>;
}
