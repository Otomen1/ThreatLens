import { readFeedReading } from "./feedDisplay";
export const hapticKey = "threatlens.phone.vibration.v1";
let lastTap = -Infinity;
export function phoneTap() {
  try {
    if (performance.now() - lastTap < 120 || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    lastTap = performance.now();
    if (localStorage.getItem(hapticKey) === "on" && navigator.userActivation?.isActive) navigator.vibrate?.(10);
  } catch { /* Device preferences can prevent vibration. */ }
}

const topicsKey="threatlens.badge.latest.v1";
export const badgeKey="threatlens.phone.badge.v1";
export function refreshBadge(ids?:string[]) {
  if(typeof navigator.setAppBadge!=="function") return;
  try {
    if(ids) localStorage.setItem(topicsKey,JSON.stringify(ids.slice(0,10)));
    if(localStorage.getItem(badgeKey)!=="on") return;
    const list:unknown=JSON.parse(localStorage.getItem(topicsKey)??"[]");
    if(!Array.isArray(list)) return;
    const read=readFeedReading();
    const unread=list.slice(0,10).filter(id=>typeof id==="string"&&!read.has("news:"+id)).length;
    void (unread?navigator.setAppBadge(unread):navigator.clearAppBadge()).catch(()=>{});
  } catch { /* Badging can be disabled at the device level. */ }
}
