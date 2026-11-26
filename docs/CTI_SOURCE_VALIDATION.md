# CTI source validation and activation gate

Status on 2026-11-26: **31 candidates, zero enabled, zero live Apify runs**.

The candidate list comes from the feature proposal. A handle in this registry is
not evidence of identity, current activity, accuracy or successful collection.
No candidate has both sufficient identity evidence and a verified recent public
post recorded in this implementation. They therefore remain disabled. No alternate
account is silently substituted when a proposed handle is unavailable or incorrect.

## Candidate registry

| Category | Candidate handles | Current status |
| --- | --- | --- |
| Vulnerabilities | `CISACyber`, `CVEnew`, `VulnCheckAI`, `watchtowrcyber`, `thezdi`, `ProjectZero`, `Horizon3Attack`, `Rapid7`, `TenableSecurity`, `Synacktiv`, `GossiTheDog`, `taviso` | Disabled; identity and recent activity pending |
| Breach reporting | `DailyDarkWeb`, `DarkWebInformer`, `FalconFeedsio`, `CyberKnow20`, `MonThreat`, `SOSIntel`, `Bank_Security`, `troyhunt`, `briankrebs` | Disabled; identity and recent activity pending |
| Ransomware | `RansomwareNews`, `TMRansomMon`, `BrettCallow`, `ransomwatch`, `ransomnews`, `rivitna2`, `uuallan`, `BushidoToken`, `Comparitech`, `BleepinComputer` | Disabled; identity and recent activity pending |

## Evidence required before activation

For a small initial set across the three categories, record:

1. An authoritative website/profile link identifying the exact X account.
2. A recent original public post URL from that account, relevant to the category.
3. The review timestamp and a short note explaining the match.
4. Any handle correction, inactivity or access limitation; preserve the candidate
   as disabled until the correction is explicitly accepted.

An owner records that review through `PUT /api/v1/cti/sources/{username}`. Enabling
requires `validated_at` within 30 days plus public HTTPS identity/activity links.
This records an owner decision; the application does not independently prove the
truth of a supplied link. The approved settings UI will expose the same controls.

The live pilot must then demonstrate that the Actor can retrieve the expected
accounts and dates. A successful category run alone cannot establish full source
coverage. Per-source outcomes distinguish observed posts from unreported coverage.

## Upstream contract versus live acceptance

The adapter uses the documented input/output formats linked in
`CTI_MONITORING.md`. Automated tests use representative fixtures and mocked API
responses. No full indexes, post datasets or paid calls are downloaded by tests.

The controlled pilot remains a separate, explicitly approved step. It must record
the actual Actor build, plan allowance, before/after account usage, requested and
returned rows, filtered diagnostics, accepted source coverage and observed cost.
Until those checks pass, monitoring remains off.
