import { it, expect } from "vitest";
import type { ProviderUsage } from "@/lib/api";
import { providerState, quotaPercent } from "./ProviderOverview";

const base = { enabled:true, configured:true, last_request_at:null, requests:0, rate_limit:100, rate_limit_remaining:null } as ProviderUsage;
it("separates configuration from actual observations",() => {
  expect(providerState(base)).toBe("Unchecked");
  expect(providerState({...base, configured:false})).toBe("Key missing");
  expect(providerState({...base, last_safe_error_code:"rate_limited"})).toBe("rate limited");
  expect(providerState({...base, last_request_at:"2026-01-01", requests:2})).toBe("Responded");
});
it("uses only reliable percentages and preserves real zero values",() => {
  expect(quotaPercent(base)).toBeNull();
  expect(quotaPercent({...base, rate_limit_remaining:100})).toBe(0);
  expect(quotaPercent({...base, rate_limit_remaining:0})).toBe(100);
  expect(quotaPercent({...base, rate_limit_remaining:101})).toBeNull();
});
