// No response cache. Only supply a static page when a document cannot reach the network.
self.addEventListener("message", event => {
  if (event.data === "ACTIVATE_UPDATE") event.waitUntil(self.skipWaiting());
});
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));
self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || request.mode !== "navigate") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || /^\/(api|_next|auth)(\/|$)/.test(url.pathname)) return;
  event.respondWith(fetch(request).catch(() => {
    const nonce = crypto.randomUUID();
    return new Response(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>ThreatLens · Offline</title><style>
body{margin:0;min-height:100dvh;display:grid;justify-items:center;align-items:safe center;background:#f3f3fb;color:#201e37;font:16px/1.55 system-ui}
details{padding:12px 0;border-top:1px solid #9389bc66}summary{cursor:pointer;min-height:44px;font-weight:600}
main{margin:calc(20px + env(safe-area-inset-top)) 20px calc(20px + env(safe-area-inset-bottom));max-width:440px;overflow-wrap:anywhere}b{color:#6644c7}h1{letter-spacing:-.04em;margin:12px 0}
a{display:inline-block;padding:10px 18px;border-radius:12px;color:white;background:#5836b6;text-decoration:none;font-weight:600}
@media(prefers-color-scheme:dark){body{background:#151422;color:#f3f1ff}b{color:#c5b3ff}}
</style></head><body><main><b>ThreatLens</b><h1>Unable to connect</h1>
<p>Check your connection and try again. Investigations and live updates need internet access.</p>
<a href="">Try again</a><section id="stories"></section>
<script nonce="${nonce}">
window.addEventListener("online",()=>{
  const heading = document.querySelector("h1");
  heading.textContent = "Connection restored";
  heading.nextElementSibling.textContent = "Tap Try again to reopen this page.";
});
try {
  const list = document.getElementById("stories");
  const stories = JSON.parse(localStorage.getItem("threatlens.offline.news.v1") || "[]");
  if (Array.isArray(stories) && stories.length) {
    const h = document.createElement("h2");
    h.textContent = "Saved summaries";
    list.append(h);
    for (const story of stories.slice(0,50)) {
      if (!story || ![story.title,story.source,story.published,story.summary].every(v=>typeof v==="string")) continue;
      const row = document.createElement("details");
      const label = document.createElement("summary");
      label.textContent = story.title;
      const copy = document.createElement("p");
      copy.textContent = story.source+" · "+story.published.slice(0,10)+" — "+story.summary;
      row.open = location.pathname === "/threat-feed/"+encodeURIComponent(story.id);
      row.append(label,copy);
      list.append(row);
    }
  }
} catch {}
</script></main></body></html>`, {
    status: 503,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'" },
    });
  }));
});
