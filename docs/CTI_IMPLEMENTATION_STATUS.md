# CTI implementation status

Local verification: 2026-11-27. Production activation is pending.

## Completed locally

- Fixed-host Apify REST adapter with bounded JSON downloads, safe failures and
  documented account/input/output contracts.
- Free-plan-only accounting, account-wide usage, $5 maximum allowance, $0.25
  safety reserve, durable reservations, per-run charge caps and manual cooldowns.
- Serialized PostgreSQL/SQLite transactions and an in-memory test adapter.
- Three category allocations, shared daily/monthly limits, Malaysia-time schedule,
  asynchronous starts, authenticated callbacks and checkpointed ingestion.
- Recovery of ambiguous starts without blindly launching another chargeable run.
- Normalized string post IDs, exact CVE references, deterministic labels,
  credential-material rejection and source-attributed verification.
- Owner-only read/bookmark/review/source/settings APIs and scoped machine secrets.
- Ninety-day unbookmarked retention, bounded bookmarks, billing-aware log cleanup.
- Passive usage, configuration and health response additions.
- Disabled-by-default GitHub collection workflow, environment example and migration.
- Interactive desktop/mobile design preview covering monitor, details, settings,
  usage, initial loading, empty results and retained reports after an update error.
- Approved owner-only application UI for browsing reports, bookmarking, evidence
  reviews, source validation, manual collection and credit reporting.

## Verification evidence

| Check | Result |
| --- | --- |
| Ruff, complete backend | Passed |
| Strict mypy | Passed, 262 source files |
| Focused CTI tests | 58 passed, memory and SQLite plus HTTP/API fixtures |
| Complete backend tests | 3,213 passed, 1 skipped |
| Frontend lint | Passed |
| Frontend unit tests | 317 passed |
| Next.js production build and TypeScript | Passed with Webpack. Local Turbopack failed to start its CSS worker. |
| Selected browser workflows for CTI, navigation, regions and owner access | 21 passed |
| Desktop/mobile design interactions | Passed; no script errors or mobile overflow |

The backend suite emits two existing Starlette/httpx/AnyIO deprecation warnings.
The browser suite emits Node color-environment notices. Neither failed a check.

## Pending gates

1. Exact account identity and recent-activity validation for the initial sources.
   All 31 candidates remain disabled; see `CTI_SOURCE_VALIDATION.md`.
2. Supabase migration, server-only configuration and scheduled/callback secrets.
3. Separate authorization for a live pilot, push and production changes.
4. Live PostgreSQL transaction/RLS acceptance and real Apify billing/coverage checks.
