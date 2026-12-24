import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vitest";
import type { InvestigationResponse, InvestigationSummary } from "@/lib/api";
import { ResultOverview } from "./ResultOverview";
const summary = { entity_value: "example.test", posture: 3, overall_confidence: { band: "moderate", score: 54, contested: true }, findings: Array.from({ length: 5 }, (_, i) => ({ id: String(i), title: `Finding ${i}` })), recommendations: [{ action: "Inspect evidence" }] } as InvestigationSummary;
it("keeps old summary-only records honest and bounds key findings", () => {
  const html = renderToStaticMarkup(createElement(ResultOverview, { summary, saved: true, scope: "unique" }));
  expect(html).toContain("Summary-only record"); expect(html).toContain("Saved to database"); expect(html).toContain('href="#unique-findings"'); expect(html).not.toContain("Finding 3"); expect(html).not.toContain("safe verdict");
});
it("shows cached, partial and conflicting coverage without changing assessment scores", () => {
  const data = { threat_intelligence: { providers: [{ provider: "otx", status: "timeout" }], agreement: { conflicted: true } }, cache: { status: "hit", age_seconds: 20, expires_at: "2026-01-01T12:00:00Z" } } as unknown as InvestigationResponse;
  const html = renderToStaticMarkup(createElement(ResultOverview, { summary, data }));
  expect(html).toContain("Partial coverage"); expect(html).toContain("Conflicting evidence"); expect(html).toContain("20s old"); expect(html).toContain("(54)"); expect(html).toContain("Temporary");
});

it("separates cached attempts, no records, unavailable sources and zero remaining", () => {
  const data = {
    threat_intelligence: { providers: [{ provider: "otx", status: "not_found" }, { provider: "vt", status: "error" }] },
    exposure: { findings: [{ provider: "exposure", status: "ok" }] },
    identity: { findings: [{ provider: "identity", status: "unsupported" }] },
    provider_attempts: { otx: 2 }, quota_at_scan: { otx: 0 }, skipped_unconfigured: ["missing"],
    cache: { status: "hit", age_seconds: 60 },
  } as unknown as InvestigationResponse;
  const html = renderToStaticMarkup(createElement(ResultOverview, { summary, data }));
  for (const label of ["2 of 3 responded", "0 new requests", "Attempts · 2", "No records",
    "Remaining at scan · 0", "Not reported", "Unsupported", "missing"]) expect(html).toContain(label);
});
it("never infers zero usage for a legacy saved snapshot", () => {
  const data = { threat_intelligence: { providers: [] } } as unknown as InvestigationResponse;
  const html = renderToStaticMarkup(createElement(ResultOverview, { summary, data, saved: true }));
  expect(html).toContain("Usage not recorded");
  expect(html).not.toContain("0 new requests");
});
