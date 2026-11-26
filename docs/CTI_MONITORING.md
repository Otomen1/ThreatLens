# Private CTI monitoring

This integration collects public X reports through `xquik/x-tweet-scraper`. It uses
the existing owner account, FastAPI backend and database. The desktop and mobile
UI must be reviewed and approved before application UI integration.

## Availability and activation

Monitoring defaults to disabled at deployment and in persisted settings. All 31
candidate accounts start disabled. An owner must record identity and recent-post
evidence before enabling a source. Sources without validation or observed relevant
posts in the last 30 days are excluded. Successful batches do not imply that every
requested account returned posts. See `CTI_SOURCE_VALIDATION.md` for candidate status.

The integration covers vulnerabilities, breach reporting and ransomware. A daily
brief selects up to 20 posts with an 8/6/6 allocation and redistributes unused
slots. All other relevant posts remain in the paginated archive. Counts refer to
reports, not independently established incidents.

## Required setup, in order

1. Confirm an Apify **Free** account at https://console.apify.com/billing.
2. Apply `supabase/migrations/202611260001_cti_monitor.sql` using Supabase SQL
   Editor. PostgreSQL runtime never runs CTI DDL. SQLite creates equivalent local tables.
3. Add the server-only values below to the Vercel project. Keep credentials out of
   frontend-prefixed variables and Git. Generate independent scheduler/callback secrets.
4. Add `CTI_CRON_SECRET` and `CTI_TICK_URL` to GitHub Actions repository secrets.
   The latter ends with `/api/v1/cti/internal/tick` on the production HTTPS domain.
5. Complete source validation and the UI review. Enable only the approved sources.
6. With explicit live-test approval, set the deployment gate to true, redeploy, and
   request `POST /api/v1/cti/pilot` using owner authentication. Review charges and results.
7. After pilot acceptance, enable persisted settings using the owner settings API.
   The optional approved UI will provide these controls.

| Server variable | Value |
| --- | --- |
| `APIFY_API_TOKEN` | Restricted server-side token with required Actor, usage and dataset access |
| `CTI_MONITORING_ENABLED` | `false` initially |
| `CTI_CRON_SECRET` | Independent random secret for scheduler calls |
| `CTI_WEBHOOK_SECRET` | Independent random secret for completion calls |
| `CTI_WEBHOOK_URL` | Production HTTPS URL ending `/api/v1/cti/internal/completion` |

Existing `DATABASE_URL` and `THREATLENS_OWNER_USER_ID` remain required. No Apify
token is needed in GitHub Actions. No local PC or Ollama connection is involved.

## Free-credit accounting

Before every batch and immediately before each launch, the provider reads `/users/me`,
`/users/me/usage/monthly` and
`/users/me/limits`. It requires tier `FREE`, zero monthly base price, a current
matching usage cycle, and a valid allowance. The usable allowance is the smallest
of the account credit, account usage limit and $5 application ceiling.

The ledger accounts for account-wide usage, including other Actors, plus outstanding
ThreatLens reservations and a $0.25 safety reserve. Reservations and launch intents
are persisted in one serialized transaction. Currency uses integer microdollars.
Normal category runs reserve at most $0.025 each. The controlled pilot allows at
most five rows per category and reserves $0.099999 across the three categories.

Each run has a 180-second timeout and a provider spending cap. Provider enforcement
and billing may lag, so the application does not promise precise zero overshoot.
Keep the account on Free, where Apify applies its own account-level credit stop.
The adapter rejects paid plans, unknown usage and mismatched cycle metadata.

After a terminal run, retain its reservation for at least 15 minutes and until a
fresh usage snapshot is available. A missing reported cost retains the full hold.
Unknown launch outcomes retain reservations and block further launches until
reconciled. Do not blindly retry a timed-out Actor start request.
Unattempted reservations interrupted for ten minutes are cancelled without a charge.
An interrupted launch attempt remains unknown, because the Actor may already exist.
The callback can recover its identity after checking the Actor and exact saved input.

Default limits are 60 requested rows/day and 1,860/calendar month. Retries and
manual requests share these limits, using the Malaysia calendar. Cancelled launch
intents conservatively count toward requested-row limits. The daily brief is not a
promise of 20 posts.
The estimate of $0.279 for 1,860 rows uses the advertised $0.00015 row price and
excludes platform charges, storage, proxy and transfer costs. Validate actual usage.

## Scheduling and ingestion

The single CTI GitHub workflow wakes at Malaysia 07:00, 13:00, 19:00 and 01:00.
Persisted settings select daily, 12-hour or 6-hour collection. The scheduler checks
due state before starting a batch. It also reconciles known unfinished runs.
Manual refresh has a 30-minute cooldown. Credit-only checks have a five-minute cooldown.

Actor starts are asynchronous. Completion uses an Apify HTTP callback with a secret
Authorization header. Callback run IDs must match a local run, and run status and
dataset identity are read from Apify. Dataset ingestion is paginated, checkpointed
and idempotent. Each callback reads at most four pages of 20 rows.

Default input uses `twitterHandles`, `maxItems`, `maxItemsPerTarget`, `queryType`,
`since_time`, `until_time` and documented `tweetTypes` exclusions. Check the source
schema before a live pilot. Date bounds begin at the last complete interval with
30 minutes overlap, capped to 72 hours. First collection looks back 24 hours.
Capped results remain explicitly partial and do not establish full source coverage.

GitHub schedules can be late and can be disabled after repository inactivity.
Check Actions if collection becomes overdue. Disabling the persisted setting
stops new batches. Setting `CTI_MONITORING_ENABLED=false` is the deployment kill switch.

## Owner API

All normal routes use existing owner authentication and `private, no-store`.

- `GET /api/v1/cti/home`, `/posts`, `/posts/{id}`, `/sources`, `/settings`, `/runs`
- `PATCH /api/v1/cti/settings` with bounded settings fields
- `PUT /api/v1/cti/sources/{username}` to record validation and enable a source
- `DELETE /api/v1/cti/sources/{username}` to retain a disabled tombstone
- `PATCH /api/v1/cti/posts/{id}/state` for read/bookmark state
- `POST /api/v1/cti/posts/{id}/review` with reason and supporting HTTPS evidence
- `POST /api/v1/cti/refresh`, `/pilot`, `/usage/check`
- `POST /api/v1/cti/runs/{id}/reconcile` with `provider_run_id` to recover a known
  upstream run after an ambiguous start; upstream Actor and input must match

Scheduler and completion credentials authorize only their exact POST endpoints.
They cannot read posts, modify settings or access other owner APIs.

## Reporting and privacy

Automatic posts remain source-reported. Official confirmation and corroboration
are owner reviews with evidence, not consequences of account reputation or likes.
Critical priority requires official-confirmation evidence. Malaysia relevance uses
explicit mentions in post text and never changes incident severity automatically.
Exact CVE links provide shared vulnerability context, not proof of the same incident.

Post text is treated as untrusted data. No links in it are fetched. Original X URLs
are reconstructed from the validated username and string post ID. The normalizer
rejects obvious credential dumps and private-key/token material. This filter is
conservative and does not guarantee detection of every form of personal data.

Unbookmarked posts expire after 90 days. Bookmarked records may persist until
removed, with a 500-bookmark ceiling. Removal requirements take precedence over
bookmarks. CTI storage is currently outside investigation/Case backup bundles.
Database backup/restore remains the way to protect the complete CTI database.

## Usage and health

`/api/v1/system/usage` gains an optional `apify` snapshot with allowance, usage,
reservations, available credit, cycle dates and last check. `/system/health` gains
collector status when configured. Dashboard reads never run Actors or query billing.
The configuration response includes an optional CTI configuration flag. The approved
UI will show the credit ring/card and a Check credit usage action. These new frontend
controls have not yet been integrated; the standalone preview is for design approval.

Completed run logs expire after 30 days, except entries needed for the current
billing cycle or unresolved accounting. Reviews expire with their parent posts.
The adapter redacts Apify request queries from the HTTP client's normal request logs,
because ad-hoc webhook definitions include the callback credential.

## Verification and rollout boundaries

Run `pytest tests/test_cti_monitor.py`, Ruff and strict mypy. Fixtures and HTTP mocks
are used in automated tests. A successful mocked suite does not establish live
source availability, PostgreSQL role configuration or actual Apify charges.

No live test, external account change, production push or automatic monitoring
activation is part of local verification. Obtain the approvals recorded in the
feature plan and include observed results in the final rollout report.

## Upstream contracts checked during development

- https://apify.com/xquik/x-tweet-scraper/input-schema
- https://apify.com/xquik/x-tweet-scraper/output-schema
- https://apify.com/xquik/x-tweet-scraper/pricing
- https://docs.apify.com/api/v2/actors-runs-post
- https://docs.apify.com/api/v2/users-me-get
- https://docs.apify.com/api/v2/users-me-usage-monthly-get
- https://docs.apify.com/api/v2/users-me-limits-get
- https://docs.apify.com/integrations/webhooks/actions
