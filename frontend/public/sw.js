// No response cache. Only supply a static page when a document cannot reach the network.
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));
self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET" || request.mode !== "navigate") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || /^\/(api|_next|auth)(\/|$)/.test(url.pathname)) return;
  event.respondWith(fetch(request).catch(() => new Response(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ThreatLens · Offline</title><style>
body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#f3f3fb;color:#201e37;font:16px/1.55 system-ui}
main{margin:20px;max-width:370px}b{color:#6644c7}h1{letter-spacing:-.04em;margin:12px 0}
a{display:inline-block;padding:10px 18px;border-radius:12px;color:white;background:#5836b6;text-decoration:none;font-weight:600}
@media(prefers-color-scheme:dark){body{background:#151422;color:#f3f1ff}b{color:#c5b3ff}}
</style></head><body><main><b>ThreatLens</b><h1>Unable to connect</h1>
<p>Check your connection and try again. Investigations and live updates need internet access.</p>
<a href="">Try again</a></main></body></html>`, {
    status: 503,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'" },
  })));
});
