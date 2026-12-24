import type {ProviderUsage} from "@/lib/api";
import {formatTimestamp} from "@/lib/dashboard";

export function providerState(p: ProviderUsage) {
  if (!p.enabled) return "Disabled";
  if (!p.configured) return "Key missing";
  if (p.last_safe_error_code) return p.last_safe_error_code.replaceAll("_"," ");
  return p.last_request_at && p.requests > 0 ? "Responded" : "Unchecked";
}

export function quotaPercent(p: ProviderUsage) {
  const limit = p.rate_limit, left = p.rate_limit_remaining;
  return limit != null && left != null && Number.isFinite(limit) && Number.isFinite(left)
    && limit > 0 && left >= 0 && left <= limit ? 100 * (limit - left) / limit : null;
}

export function ProviderOverview({ providers }: {providers: ProviderUsage[]}) {
  const active = providers.filter(p => p.configured && p.enabled);
  const issues = active.filter(p => p.last_safe_error_code);
  const responses = active.filter(p => providerState(p) === "Responded");
  if (!active.length) return null;
  return <section className="ops-overview" aria-label="Configured provider activity">
    <div className="ops-counts">
      <span><b>{responses.length}</b>Responded</span>
      <span><b>{issues.length}</b>Issues</span>
      <span><b>{active.length - responses.length - issues.length}</b>Unchecked</span>
    </div>
    {issues.length > 0 && <div className="ops-warning"><strong>Needs attention</strong>
      {issues.map(p => <p key={p.name}>{p.display_name} · {providerState(p)}</p>)}
    </div>}
  </section>;
}

export function ProviderDiagnostics({ providers }: {providers: ProviderUsage[]}) {
  return <section className="ops-list"><h2>Provider diagnostics</h2>
    <p>Based on observed requests. Opening this panel makes no provider calls.</p>
    {providers.length === 0 && <p>No provider activity available.</p>}
    {providers.map(p => <details key={p.name}>
      <summary><strong>{p.display_name}</strong><span>{providerState(p)}</span></summary>
      <p>{p.requests} requests · {p.rate_limited_count} rate limited</p>
      <p>Last attempt · {p.last_request_at ? formatTimestamp(p.last_request_at) : "Not recorded"}</p>
      <p>Remaining · {p.rate_limit_remaining ?? "Not reported"}</p>
      {p.rate_limit_reset_at && <p>Reported reset · {p.rate_limit_reset_at}</p>}
      {p.retry_after && <p>Reported retry delay · {p.retry_after}{/^\d+$/.test(p.retry_after) && " seconds"}</p>}
      {p.suggested_action && <p>{p.suggested_action}</p>}
    </details>)}
  </section>;
}

export function QuotaList({providers}: {providers:ProviderUsage[]}) {
  return <section className="ops-list">
    <h2>Reported quotas</h2>
    {!providers.some(p => quotaPercent(p) !== null) && <p>No provider reported both a usable limit and remaining quota.</p>}
    {providers.map(p => {
      const percent = quotaPercent(p);
      if (percent === null || p.rate_limit == null || p.rate_limit_remaining == null) return null;
      return <div key={p.name} className="quota-row">
        <strong>{p.display_name}</strong><b>{Math.round(percent)}%</b>
        <p>{p.rate_limit - p.rate_limit_remaining} of {p.rate_limit} used</p>
        <progress value={percent} max={100} aria-label={p.display_name + " quota used"}/>
      </div>;
    })}
    <h2>Requests observed</h2>
    {providers.map(p => <div className="quota-row" key={p.name}>
      <strong>{p.display_name}</strong><b>{p.requests} requests</b>
      {quotaPercent(p) === null && <p>{p.rate_limit_remaining == null ? "Quota not reported" : p.rate_limit_remaining + " remaining · percentage unavailable"}</p>}
    </div>)}
    <p>Up to 500 recent attempts across providers. Retries count separately. Credit charges may differ.</p>
  </section>;
}
