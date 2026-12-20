# ThreatLens

## Personal-use security

Private operations require your verified Supabase owner UUID. Before deploying
the security upgrade, configure `THREATLENS_OWNER_USER_ID` and apply the supplied
migration. See [owner setup, local history, storage and safe backups](docs/PERSONAL_SECURITY.md).

## Install ThreatLens

Use a production build on HTTPS or localhost. Open Settings → ThreatLens app and use **Install ThreatLens** when offered, or use your browser’s install menu. On iPhone or iPad, use Safari → Share → Add to Home Screen. The app starts on Search and uses the existing login and permissions.

The production service worker supplies a static connection error page for failed page navigations. Retry after reconnecting. It does not cache pages, API responses or personal data. Existing browser-local preferences, recovery and feed storage retain their own limits. Installation does not enable background collection or notifications.

## Personal investigation experience

Search stays the home page, with a compact start panel, retained results during
failed refreshes, explicit save/generate/review/export actions, and browser-local
preferences. See [experience workflow and data ownership](docs/EXPERIENCE_WORKFLOW.md).

## Threat Feed

### Workflow: freshness, search, related intelligence, and Saved

The four existing feed tabs remain public. The shared **Search** control searches
retained News, Vulnerabilities, and IOC report metadata without making provider
requests. CVEs and normalized IOCs match exactly; other terms match stored compact
report text. Each result group has independent paging. **Find PoC & Tools** only
prepares the CVE input: sign-in and an explicit Search remain required.

Related intelligence uses explicit CVE/IOC references and canonical article links,
not fuzzy campaign matching. Shared infrastructure does not establish a shared
campaign. Collection freshness is separate from publication time and browser-cache
age. A last successful scheduled collection older than eight hours is labelled
stale; pending, unavailable, disabled, and never-checked sources remain distinct.
PoC results retain their own checked time and temporary-cache semantics.

**Saved** is browser-local and versioned, with at most 500 compact bookmarks,
20 per page, and inline confirmation before clearing all. Existing News/IOC
bookmark IDs migrate on first access. Records that expired or cannot be loaded
remain bookmarked and show an unavailable state. No articles, IOC lists, API keys,
tokens, or PoC results are retained in Saved or synchronized to Supabase.

### Add a feed reference to a private Case

After signing in as the verified owner, choose **Add to Case** in a News,
Vulnerability, or IOC report detail (also available in its preview). Choose an
existing Case and confirm. The Case list is loaded only when you open the picker;
this action never runs providers, creates an investigation, imports IOC lists,
or changes a detection rule. Public feed reading remains unchanged.

Cases retain at most 100 compact references: source kind/ID, title, available
publication date, attachment time, source links, attribution and license. These
are source-reported, unverified snapshots, not proof of a shared campaign or
current malicious activity. Original feed details may expire after 30 days;
the Case's saved attribution and source links remain. **Remove reference** requires
confirmation and removes only that Case link, not a feed item or investigation.

`POST /api/v1/cases/{id}/feed` accepts only `{kind,id}` and resolves attribution
from stored metadata, never from client-supplied titles or links. Repeated saves
of the same kind/ID are idempotent, including after feed expiry. Removal uses
`DELETE /api/v1/cases/{id}/feed/{kind}/{record_id}`. Both require verified owner
sign-in and return private, no-store responses. Pending browser requests and
displayed private Case data are discarded on sign-out/account change.

References use the existing Case JSON storage, with file/SQLite/PostgreSQL
support: **no migration, extra credential or paid service is required**. Existing
Cases default to an empty reference list. Personal backups include nonempty Case
references (not the public feed dataset); legacy v1/v2 backup digests still
validate. If saving fails, keep the report open, inspect the Case or retry the
same attachment manually. No automatic retries consume requests.

Stored views support newest/oldest activity ordering, removable URL filter chips,
and Reset Filters; resetting preserves the active tab. Regional-targeting evidence
is separate from News section routing. Targeting badges require explicit source
wording about affected or targeted audiences; publisher location and `.my` hosting
alone are insufficient. Vulnerability badges identify targeting described by a
related report rather than asserting that the CVE itself targets a country.

### Observed IOC revisions

Current reports start as the baseline. Subsequent content/metadata changes record
normalized additions and removals, changed fields, commit/parser identity, and
observation time transactionally with current content and collection progress.
Unsupported source updates retain previous content; explicit deletion records
withdrawal. History is not a complete vendor archive or proof of current activity.

Retention is 30 days, at most ten revisions per report, and 20 MiB of serialized
history globally. Oldest entries are evicted when necessary, with limited-history
disclosure; current indicators are never removed merely to meet history limits.
Per-report JSON exports retain attribution and license notices. This public feed
dataset remains outside personal investigation backups.

The schema is supplied in `supabase/migrations/202610030003_feed_workflow.sql`, with
equivalent SQLite/in-memory behavior and PostgreSQL row-level security. Backend
schema initialization creates the compatible table with the existing database
role; production rollout still requires verifying its database permissions.

New public, stored-data-only endpoints: `/api/v1/threat-feed/status`,
`/api/v1/threat-feed/search`, `/api/v1/threat-feed/related/{kind}/{id}`, and
`/api/v1/threat-feed/ioc-reports/{id}/changes`. Related kinds are `news`,
`vulnerability`, and `ioc`. Public successful reads retain five-minute CDN caching;
search/related warm-instance caches are bounded and invalidated after collection.
Errors and private PoC results are not added to those caches. No paid service,
new source subscription, automatic investigation, or alerting is introduced.

ThreatLens includes a public, read-only Threat Feed at `/threat-feed`. It collects compact publisher metadata from trusted cybersecurity news and official advisory sources, retains it for 30 days, and routes each item into Global, Malaysia, or Southeast Asia. Summaries and entity extraction are deterministic; full articles remain at the publisher, and extracted entities are labelled source-reported and unverified.

Public refreshes are durably limited to once every 30 minutes. For six-hour scheduled refreshes, set `THREAT_FEED_CRON_SECRET` in Vercel, then add these GitHub repository secrets:

- `THREAT_FEED_REFRESH_URL`: `https://your-domain/api/v1/threat-feed/refresh/scheduled`
- `THREAT_FEED_CRON_SECRET`: the same long random value configured in Vercel

The workflow can also be started manually from GitHub Actions. Read state and bookmarks stay in the current browser and are not included in database backups. Source failures are isolated and never delete previously collected items.

### News and Vulnerabilities

News opens by default with the existing activity cards, one newest-first table of
the latest ten matching reports across all regions, and navigation cards for
Global, Southeast Asia and Malaysia. Regional pages show ten reports per page:
`/threat-feed/news/global`, `/threat-feed/news/southeast-asia`, and
`/threat-feed/news/malaysia`. Search, topic, publisher/source and time filters carry into each region;
regional pages also support oldest/newest sorting. Legacy `?region=...` links
redirect to the matching page. Previews, local bookmarks, column preferences and
article-to-list recovery remain available.

Filter presets are browser-local and shared across News, Vulnerabilities and IOC
Reports (including indicator-view filters). Save up to ten named presets containing
selected filters, region and sort order only. Search text, IOC values, articles,
private PoC results, credentials and pagination are never captured. Apply is
explicit and resets pagination/search; removing a preset leaves other data intact.

News, Vulnerabilities and IOC Reports offer current-page selection with **Mark
selected read** and **Save selected**. These are browser-local actions, not
investigations or database saves. Bulk bookmark saving is additive, retains
existing titles and bookmarks, and reports duplicates or the 500-bookmark limit
without evicting older entries. Reading retains the existing 500-per-kind limit.
Selection resets on filter/page changes and pauses while previous-filter results
are displayed. Raw indicator rows and private PoC results are not bulk-bookmarked.
No providers are called, migrations needed or paid services added by these controls.

Stored-feed views group search, filters, sort order and active filter chips in one
toolbar. Open **More options** for filter presets and **Table display options**.
Bulk action buttons appear only after selection; Clear Selection restores keyboard
focus to the page-selection control. The visit brief keeps its counts compact;
open **Brief details** for recent items, timestamps, privacy notes and caught-up
controls. Errors and retention warnings remain visible when details are closed.
News, vulnerability and IOC rows share readable badges and title styling; missing
severity is neutral, not a warning. Existing sticky heading labels are reused and
remain aligned below the measured search header during scrolling, resizing and
column changes. Hover/focus feedback stays subtle and respects reduced motion.

The News homepage also includes **Since your last visit**: counts and up to three
recent records each for News, Vulnerabilities and IOC Reports. The read-only
`GET /api/v1/threat-feed/activity?since=<timezone-aware timestamp>` uses the existing
compact metadata index, with one bounded database query and five-minute public
caching. It never collects sources or investigates indicators. First visits set a
baseline instead of claiming all retained reports are new. Visits older than 30
days are explicitly limited to retained activity.

Only the last successful check timestamp is kept in versioned browser-local
storage; a 30-minute tab session preserves the original comparison baseline across
filters, navigation and reloads. Neither timestamp is part of database backups.
The request sends the cutoff timestamp only, not an account ID, read history or
bookmark list. Failed or cancelled reads do not advance it. **Mark caught up**
updates the baseline without changing article read state or bookmarks. News counts
use publication dates; vulnerability and IOC counts use their source-record
activity dates, not collection timestamps, unread totals or complete source
coverage. Delayed ingestion of older records may not appear in a later interval.

The News source set also includes AhnLab ASEC (`https://asec.ahnlab.com/en/feed/`),
Fortinet FortiGuard Labs (`https://feeds.fortinet.com/fortinet/blog/threat-research`)
and ESET WeLiveSecurity (`https://www.welivesecurity.com/en/rss/feed/`). They join
the existing refresh schedule, with independent source status and failure
handling. Only bounded RSS metadata is collected; original Fortinet article links
are preferred over tracking links. Feed viewing never triggers source collection
or investigations. No new credentials, service or database migration is required.

News also includes Huntress, Microsoft Threat Intelligence, Google Threat
Intelligence / Mandiant, Check Point Research, Kaspersky Securelist and SingCERT
Alerts. Singapore's advisories and alerts have separate source filters. Select
a publisher and use the star to pin it to the top of the dropdown in this browser.
Related intelligence counts news publishers represented in the exact links shown.
These links alone do not establish independent corroboration or a shared campaign.

Homepage reads reuse the bounded combined endpoint with ten candidates per
region (at most thirty payloads) before selecting the latest ten. Regional pages
use one paginated items request, not a homepage-plus-list waterfall. Regional
browser caches retain at most three recent listings, fresh for five minutes and
available as a clearly labelled fallback for up to 24 hours; malformed/expired
entries are discarded. Background failures retain displayed reports, and obsolete
requests are cancelled. Opening the homepage does not mark all regions as read.

#### Source collection reliability

CISA Advisories uses its official RSS endpoint at
`https://cisa.gov/cybersecurity-advisories/all.xml`; MyCERT uses
`https://www.mycert.org.my/portal/rss`, and SingCERT uses its advertised
`https://www.csa.gov.sg/alerts-and-advisories/advisories/rss.xml` feed. NC4 is read
from dated advisory cards on its listing page only. MyCERT's RSS dates are taken
from its explicit “Published date” field and interpreted in Malaysia time.
Missing or malformed publication dates are never replaced with collection time.
Functional article query parameters (such as MyCERT's record ID) are preserved;
tracking parameters are removed. Previously saved NC4/SingCERT listing records
are corrected in place when their authoritative metadata is next collected,
preserving IDs and first-collection timestamps. Retention then uses corrected dates.

News collection runs at concurrency four. Blocking database persistence runs in a
worker thread, separately from the source HTTP event loop. Downloads have a
25-second overall deadline and a 2 MB streaming limit by default. The two cumulative
CISA feeds have separate limits of 5 MB for advisories and 3 MB for KEV.
Failures retain existing reports and distinguish HTTP rejection, timeout, malformed
metadata, and database storage failures. Publisher availability is not guaranteed;
there are no automatic retries or browser/anti-bot impersonation.

All Threat Feed/IOC PostgreSQL connections disable Psycopg automatic prepared
statements (`prepare_threshold=None`) for compatibility with Supabase's transaction
pooler. No new database migration, paid service or environment variable is required.
If refreshes show `DuplicatePreparedStatement`, ensure the deployed code includes
this connection configuration; changing API keys will not fix that database error.
Local SQLite and memory tests do not replace a production PostgreSQL smoke check.

The public Vulnerabilities tab groups official NVD records and related advisory/news reports by CVE, with search, severity, source, activity filters, and pagination. Reports without a CVE remain available. Scores retain their source and CVSS version; missing scores display as “Not rated.” A reported zero-day requires explicit source wording; CISA KEV membership indicates known exploitation, not necessarily a zero-day.

NVD uses its public API without an API key. Collection initially covers seven days and subsequently uses incremental modification windows. Each refresh requests at most three pages, sequentially, with six seconds between requests. Unfinished pagination is persisted and resumed at the next refresh; the interface shows partial or delayed synchronization rather than promising a complete, real-time CVE catalogue. Records remain in the rolling 30-day activity window; older CVEs can return through recent KEV additions or reports.

The existing scheduled/manual refresh collects both views. A database-backed, owner-checked lease prevents overlapping collection, and public attempts respect the 30-minute cooldown even when sources fail. Source failures retain saved records and do not advance unsuccessful synchronization cursors. The new tables are initialized by the storage adapter; `supabase/migrations/202610030001_feed_vulnerabilities.sql` provides the equivalent PostgreSQL migration with row-level security. Local SQLite and in-memory development remain supported.

Both tabs keep separate compact browser caches and reading state. Vulnerability responses are cached for five minutes, with a last-successful browser fallback for up to 24 hours. Filters and the active tab are encoded in the URL. Opening a CVE never automatically investigates it; the **Investigate CVE** link prepares the existing search workflow. No paid service or new credentials are required.

### IOC Reports

`/threat-feed?tab=iocs` provides public report and indicator views. Collection uses only the
official IOC repositories from Cisco Talos, Unit 42, ESET,
[Volexity](https://github.com/volexity/threat-intel) and
[Zscaler ThreatLabz](https://github.com/ThreatLabz/iocs). A SophosLabs CSV adapter
is present but importing is disabled pending verification of redistribution terms. Its source
link and license-pending status remain visible. No API key or paid service is introduced.

The existing leased, six-hour scheduled/30-minute public refresh also performs bounded IOC
collection: at most 12 GitHub API calls across vendors, five files per vendor, 55 seconds per
vendor, 2 MB per file, and 5,000 indicators per file. GitHub rate-limit/reset headers defer
collection without automatic retries. Discovery starts with the previous 30 days of repository
activity, not a historical catalogue. Only one queued commit per source is processed per pass;
backlogs resume on later refreshes. Partial, unavailable, timed-out, rate-limited, storage-limited,
and license-pending states are shown in the tab and Settings. Unsupported commit/file formats
can require an adapter update; they never imply that the vendor has no indicators.

Volexity imports typed values from year/report/iocs.csv for IP addresses, hostnames,
URLs and SHA-256 file hashes. ThreatLabz imports explicit IOCs.txt lists and
ip_addresses_*.txt lists in report folders. Other files, including JA4 fingerprint
lists, are excluded for these vendors. JSON and CSV exports include the vendor
license notices. A successful check can find no reports in the retained window.

Supported sources include exact simple Talos STIX indicator patterns, explicit Unit 42 IOC
sections, ESET hash lists/IOC Markdown tables, and supported typed CSV/JSON fields. Complex STIX
patterns, arbitrary prose, package-name lists, PDFs, credentials, binaries, scripts, archives,
YARA and Snort rule files are not collected. No executable content is downloaded, no article is
republished, and collection never invokes investigation/TI providers or targets. Full articles,
malware names, actors, publication dates and recommendations are not invented from file names.
Titles default to labelled source-file names; publisher report links appear only when explicitly
present on an allowlisted publisher host.

Every record is **source-reported, not independently verified, current activity unknown**.
Publication, repository-update and collection dates are separate; a missing publication date is
“Not supplied.” Recent counts refer to repository activity, not newly discovered or active malware.
Domains/URLs display defanged. Investigation buttons only prepare the existing search workflow;
selected batches are limited to 20. CSV/JSON exports preserve normalized/original values, source
links, verification wording and attribution; ESET exports include its complete BSD notice and
disclaimer. CSV formula prefixes are escaped. Copy defaults to defanged values, with normalized
copy explicitly labelled. Read/bookmark IDs are browser-local and excluded from server backups.

Migration `supabase/migrations/202610030002_ioc_reports.sql` adds report, indicator and provenance
tables with indexes and row-level security. Backend initialization also creates the compatible
schema; direct public database access has no policies. PostgreSQL is required on Vercel: missing
durable configuration returns unavailable rather than silently using ephemeral memory. SQLite and
memory are supported for local development. Report replacement and its resume state commit in one
transaction. Older source revisions cannot overwrite a newer imported report; withdrawn files clear
only their own associations. Retention is 30 days of repository activity. Collection stops at 500
reports, 50,000 unique indicators or 100,000 associations instead of consuming unbounded storage;
pending work remains available after retention cleanup. Existing free-tier account limits still apply.

Public endpoints: `GET /api/v1/threat-feed/ioc-reports`, `/indicators`,
`/ioc-reports/sources`, `/ioc-reports/{id}` and `/ioc-reports/{id}/indicators`.
Listing filters support exact normalized IOC or report-title search, vendor, type, hours and
pagination. Lists use five-minute caching and a bounded versioned browser fallback for 24 hours;
report details are not browser-cached. Browser navigation never triggers source collection. This
reconstructible public dataset is not included in personal investigation/case backups; export a
report separately when you need an offline copy. Push/deployment and live PostgreSQL verification
remain separate from local implementation checks.

### Online PoC & Tools lookup

The third Threat Feed tab, `/threat-feed?tab=poc`, looks up a single CVE in official [Rapid7 Metasploit metadata](https://github.com/rapid7/metasploit-framework/blob/master/db/modules_metadata_base.json) and [ProjectDiscovery Nuclei metadata](https://github.com/projectdiscovery/nuclei-templates/blob/main/cves.json). The page is public, but searching requires a validated Supabase session. `POST /api/v1/poc/lookup/{source}` is private, fails closed when sign-in configuration is absent, and returns `Cache-Control: private, no-store`. A prefilled CVE does not trigger a lookup until Search is pressed.

Each source finishes independently. Successful results survive failures from another source, and retries are manual. “CVE reference confirmed” means an explicit CVE reference exists in official metadata—not that a resource works, is safe, or proves a system vulnerable. All resources are **not locally tested**; Nuclei detection templates are not necessarily passive or harmless. Coverage is limited to these indexes. No matches from a healthy source is different from an unavailable source. Exploit-DB and community PoCs are not included.

Only metadata is fetched: no Ruby modules, YAML templates, executable files, repository archives, or target scans. There is no persistent catalogue or browser search history. Parsed indexes are cached in bounded process memory for one hour, with clearly labelled fallback metadata up to 24 hours old after a failure. Cold starts discard this cache. Two owner-checked operational records in existing `threat_feed_state` protect source downloads with a 30-second lease and one-minute cooldown across PostgreSQL instances; SQLite uses equivalent transactions and local memory is development-only. No migration or paid cache is needed. “Check latest” bypasses the warm cache but cannot bypass cooldowns.

Downloads are capped at 16 MB for Metasploit and 8 MB for Nuclei, use fixed URLs without redirects, and have a 20-second overall deadline; the browser stops each request after 25 seconds. Results are capped at 100 matches per source with a truncation notice. The shared Python function explicitly retains a 300-second duration compatible with Vercel Hobby Fluid Compute, so this does not shorten the existing feed-refresh budget. Check that Fluid Compute and the function duration are active during deployment verification. Existing free-tier usage limits still apply.

**A search-first, deterministic threat-intelligence and investigation platform.**

[![CI](https://github.com/Otomen1/ThreatLens/actions/workflows/ci.yml/badge.svg)](https://github.com/Otomen1/ThreatLens/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-1.2.0-blue)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

---

## Overview

**What is ThreatLens?**
ThreatLens is an investigation platform built around one idea: *every investigation begins with understanding the indicator.* Paste anything into the search box — an IP, domain, URL, file hash, CVE, MITRE ATT&CK technique, CWE, CAPEC, threat actor, or malware family — and ThreatLens deterministically identifies the entity, routes it to the intelligence sources that can answer for it, aggregates the evidence, and runs a deterministic reasoning engine that produces **findings, confidence, priority, and recommendations**. An optional AI layer then *explains* the result in plain language — it never produces it.

**What problems does it solve?**

- **Indicator triage is slow and manual.** Analysts pivot across half a dozen TI portals per indicator. ThreatLens federates providers behind one search box and one aggregated, attributed result.
- **Verdicts are opaque.** Most tools emit a score with no reasoning. Every ThreatLens finding carries its evidence, the rule that produced it, a four-factor confidence breakdown, and a derived priority — fully explainable, fully reproducible.
- **AI answers can't be trusted for security decisions.** ThreatLens keeps AI strictly downstream: the deterministic engine is the single source of truth, and the AI layer can only narrate it (with code-enforced grounding), never alter it.

**Who is it for?**
SOC analysts, incident responders, detection engineers, and threat-intel teams who want fast, explainable, reproducible indicator investigations — self-hosted, offline-capable, and free of black-box verdicts.

---

## Features

| Feature | Description |
|---|---|
| **Threat Intelligence** | Async, concurrent enrichment from external TI providers (AbuseIPDB, AlienVault OTX, URLhaus, MalwareBazaar) with per-provider status, graceful partial failure, and attributed evidence. |
| **Knowledge Intelligence** | Offline, bundled reference knowledge: MITRE ATT&CK (techniques, groups, software), NVD/CVE, CWE, and CAPEC — no network or keys required. |
| **Reasoning Engine v1.0 (frozen)** | A pure, deterministic engine: weighted evidence assembly → typed finding rules → four-factor confidence (authority · agreement · corroboration · freshness) → derived priority → recommendation rollup. Content-addressed finding IDs; identical inputs always produce identical output. |
| **AI Explanation** | Optional, downstream narration of a completed investigation via Ollama (local LLM). Grounded in code — hallucinated findings/recommendations are dropped. Disabled by default. |
| **Detection Engineering** | A pure, deterministic downstream consumer that converts findings into a content-addressed `DetectionPackage` (`POST /api/v1/detections`). Ships **nine** generators — **Sigma**, **YARA**, **Suricata + Snort** (network), and native **SIEM** queries for **Splunk (SPL), Microsoft Sentinel (KQL), Elastic (ES\|QL), Google Chronicle (YARA-L), and IBM QRadar (AQL)** — so one investigation yields complementary detections across every format. It never alters the investigation. |
| **Detection Knowledge Library** | A separate, **read-only** downstream subsystem that discovers, normalizes, indexes, searches, and recommends **community** detections (SigmaHQ, YARA-Rules, Emerging Threats, Elastic, Microsoft, Talos, Splunk). Deterministic 0–100 similarity + exact/partial/related matching — **no AI, no embeddings** — with full provenance (repository · author · license · version · URL). Offline once synced; a *community* detection is never merged with a *generated* one. |
| **Investigation Workspace** | A Next.js analyst UI: assessment headline, priority-ordered recommendations, expandable finding cards with confidence breakdowns, provider details, relationships, and references. |
| **Saved Investigations (Phase 8.0-8.5)** | A persistence layer over completed investigations — save, load, update, delete, list, search, and filter (by status/severity/type/tag) at **`/workspace`**. Local file-backed storage, no auth, single-user. Consumes existing `InvestigationSummary`/`DetectionPackage` output verbatim; generates nothing. Distinct from the Investigation Workspace analyst UI above — see [`docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md`](docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md) for the naming disambiguation. Phase 8.1 adds a read-only, derived **Timeline** — chronological events reconstructed only from evidence that already carries an explicit timestamp; see [`docs/architecture/PHASE-8.1-INVESTIGATION-TIMELINE.md`](docs/architecture/PHASE-8.1-INVESTIGATION-TIMELINE.md). Phase 8.2 adds a read-only, derived **Evidence Graph** — entities and relationships reconstructed only from a finding's explicit `Relationship`s and correlation observations; see [`docs/architecture/PHASE-8.2-EVIDENCE-RELATIONSHIP-GRAPH.md`](docs/architecture/PHASE-8.2-EVIDENCE-RELATIONSHIP-GRAPH.md). Phase 8.3 makes that graph **interactive** — pan/zoom/fit-view, click-to-inspect, search, and filter over the same unchanged API data via React Flow; see [`docs/architecture/PHASE-8.3-INTERACTIVE-EVIDENCE-GRAPH.md`](docs/architecture/PHASE-8.3-INTERACTIVE-EVIDENCE-GRAPH.md). Phase 8.4 adds a deterministic **JSON export** and a print-friendly **analyst report view** — a single composed projection of the saved record plus its Timeline and Evidence Graph, at `/workspace/{id}/report`; see [`docs/architecture/PHASE-8.4-WORKSPACE-EXPORT-AND-INVESTIGATION-REPORTING.md`](docs/architecture/PHASE-8.4-WORKSPACE-EXPORT-AND-INVESTIGATION-REPORTING.md). **Phase 8.5** freezes the Workspace/Timeline/Graph/Report/Export contracts (no behavior change), verifies backward compatibility, and records a performance baseline; see [`docs/architecture/WORKSPACE-PLATFORM.md`](docs/architecture/WORKSPACE-PLATFORM.md). |
| **Case Management (Phase 9.0)** | An operational layer **above** the Workspace platform at **`/cases`**: a `Case` organizes zero or more saved investigations by reference, with status, priority, owner, tags, and append-only notes. It uses PostgreSQL when `THREATLENS_STORAGE_BACKEND=postgres`, with SQLite/file fallbacks for local use. |
| **Provider Framework** | Plug-in architecture for both TI and knowledge providers — declare metadata, return the canonical `IntelligenceResult`, register in one place. |
| **Offline Operation** | Detection, knowledge lookup, reasoning, and the full test suite run with zero network access. External TI and AI are optional add-ons. |
| **Deterministic Reasoning** | No AI, no randomness, no wall-clock dependence in the core. Regression-locked by golden snapshots (155 pinned investigations across two suites). |

---

## Screenshots

> Screenshots live in `docs/screenshots/`. Placeholders below — capture from a local run (`uvicorn threatlens.api.app:app` + `npm run dev`).

| View | Screenshot |
|---|---|
| Home (search) | `docs/screenshots/home.png` *(placeholder)* |
| Investigation Workspace | `docs/screenshots/investigation-workspace.png` *(placeholder)* |
| Findings | `docs/screenshots/findings.png` *(placeholder)* |
| Recommendations | `docs/screenshots/recommendations.png` *(placeholder)* |
| AI Explanation | `docs/screenshots/ai-explanation.png` *(placeholder)* |
| Operational Dashboard | `docs/screenshots/operational-dashboard.png` *(placeholder)* |
| Exposure Intelligence | `docs/screenshots/exposure-intelligence.png` *(placeholder)* |

---

## Architecture

```
                       query (any indicator)
                              │
                              ▼
                ┌─────────────────────────────┐
                │  Entity Detection Engine    │   deterministic, offline
                │  (21 entity types)          │
                └──────────────┬──────────────┘
                               │
                ┌──────────────┴──────────────┐
                ▼                             ▼
   ┌────────────────────────┐    ┌────────────────────────┐
   │ Threat Intelligence    │    │ Knowledge Providers    │
   │ AbuseIPDB · OTX        │    │ MITRE ATT&CK · NVD     │
   │ URLhaus · MalwareBazaar│    │ CWE · CAPEC (bundled)  │
   └───────────┬────────────┘    └───────────┬────────────┘
               └──────────────┬──────────────┘
                              ▼
                ┌─────────────────────────────┐
                │  Investigation Service      │   concurrent, partial-failure safe
                │  + Aggregation (attributed) │
                └──────────────┬──────────────┘
                               ▼
                ┌─────────────────────────────┐
                │  Reasoning Engine v1.0      │   pure · deterministic · explainable
                │  evidence → findings →      │
                │  confidence → priority →    │
                │  recommendations            │
                └──────────────┬──────────────┘
                               ▼
                     InvestigationSummary        (the immutable source of truth)
                               │
        ┌──────────────┬───────┴───────┬──────────────────┐
        ▼              ▼               ▼                  ▼
   AI Explanation   Detection      Timeline          Case Management
   (Ollama, now)    Engineering    (future)          (future)
                    (future)
```

Every downstream consumer — the AI layer today; detection engineering, timeline, and case management later — reads the immutable `InvestigationSummary`. **Nothing downstream can write back into findings, confidence, severity, priority, or recommendations.**

Deep dives: [`docs/architecture/PHASE-0-ARCHITECTURE.md`](docs/architecture/PHASE-0-ARCHITECTURE.md) (platform), [`docs/architecture/PHASE-3.15-REASONING-ENGINE-V1.md`](docs/architecture/PHASE-3.15-REASONING-ENGINE-V1.md) (reasoning engine reference), [`docs/validation/PHASE-3.16-VALIDATION-REPORT.md`](docs/validation/PHASE-3.16-VALIDATION-REPORT.md) (validation report).

---

## Supported Entity Types

| Category | Types |
|---|---|
| Network indicators | `ipv4` · `ipv6` · `domain` · `url` · `email` |
| File hashes | `md5` · `sha1` · `sha256` |
| Structured references | `cve` · `cwe` · `capec` · `mitre_technique` · `registry_key` |
| Host artifacts | `process_name` · `powershell_command` · `windows_api` · `file_name` |
| Threat knowledge (reference-backed) | `threat_actor` · `malware_family` |
| Fallbacks | `freetext` · `unknown` |

Defanged input (`hxxp://evil[.]com`) is detected and normalized. Unclassifiable input resolves to `freetext`/`unknown` — never an error.

---

## Installation

### Backend (FastAPI, Python 3.11+)

```bash
cd backend
pip install -e ".[dev]"
uvicorn threatlens.api.app:app --reload        # http://localhost:8000
```

Verify:

```bash
curl -X POST localhost:8000/api/v1/investigate \
  -H 'content-type: application/json' -d '{"query":"T1059"}'
```

### Frontend (Next.js 16, Node 20+)

```bash
cd frontend
npm ci
NEXT_PUBLIC_API_URL=http://localhost:8000/api/v1 npm run dev   # http://localhost:3000
```

Production: `npm run build && npm start`. The frontend also deploys to Vercel (see `frontend/vercel.json`; the detection API ships as a Vercel Python function via `frontend/api/index.py`). Vercel's function filesystem is read-only outside `/tmp`, so `frontend/vercel.json` sets `THREATLENS_WORKSPACE_DIR=/tmp/threatlens/workspace` for the deployed function — see the Investigation Workspace row below for what this does and does not guarantee.

### Reliability, validation, and backup

- Detection generation is fault-isolated: a failed format is reported in `generation_issues` while healthy formats remain available.
- Validation labels distinguish built-in structural checks from optional native compilation. Install `pySigma` and/or `yara-python` locally for stronger checks; Vercel safely falls back to structural validation. Live SIEM execution is not implied.
- Field-mapping profile names and versions are embedded in generated artifact metadata and displayed in the Detection Workspace.
- Every generated rule includes an explainable 0–100 readiness score and evidence-freshness status. These are triage aids, not proof that a rule will work in a live SIEM.
- Investigation results show provider agreement while keeping malicious, suspicious, benign, unknown, no-data, and failed lookups distinct.
- With `THREATLENS_STORAGE_BACKEND=postgres`, both investigations and Cases use `DATABASE_URL`.
- The authenticated **Settings** page downloads a versioned JSON backup, validates it, and can run an isolated in-memory test restore before a non-destructive live restore. Restore adds missing records and updates matching IDs only when the backup record is newer; it never deletes records. PostgreSQL restores commit investigations and cases in one transaction. Backups are limited to 10 MB and 5,000 records per collection, and never contain environment variables or API keys.
- Private API routes validate the signed-in Supabase access token. Health and Threat Feed routes remain public; automation may optionally use `THREATLENS_API_KEY` as a server-side service credential. Never expose that service key through a `NEXT_PUBLIC_` variable.
- CI runs Ruff, strict mypy, backend/frontend tests, a production build, mocked-auth Playwright, and a high-confidence credential scan. Dependabot checks Python, npm, and GitHub Actions weekly at no cost.

### Ollama (optional — AI explanations)

```bash
# install Ollama (https://ollama.com), then:
ollama pull qwen3:4b
export AI_ENABLED=true          # AI is OFF by default
uvicorn threatlens.api.app:app
```

ThreatLens functions identically without Ollama — the AI card simply reports "AI explanation unavailable." See **[AI Setup](#ai-setup)** below for the full five-minute guide, model recommendations, and troubleshooting.

### Docker

Container packaging (single-node `docker-compose`: API + frontend + reverse proxy) is planned alongside the deployment-hardening milestone and is not part of v1.0.0. The platform runs today via the backend/frontend steps above.

### Configuration

```bash
cp backend/.env.example backend/.env    # then fill in provider keys (all optional)
```

---

## Configuration Reference

All variables are optional — with none set, ThreatLens runs fully offline (knowledge + reasoning only).

### Backend — threat-intelligence providers

| Variable | Purpose |
|---|---|
| `ABUSE_CH_AUTH_KEY` | Shared [abuse.ch](https://auth.abuse.ch) Auth-Key used by MalwareBazaar and URLhaus. |
| `MALWAREBAZAAR_AUTH_KEY` | Optional per-provider override of the shared abuse.ch key. |
| `URLHAUS_AUTH_KEY` | Optional per-provider override of the shared abuse.ch key. |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com) key — IPv4/IPv6 reputation. |
| `OTX_API_KEY` | [AlienVault OTX](https://otx.alienvault.com) key (OTX also works anonymously). |

### Backend — server & AI

| Variable | Default | Purpose |
|---|---|---|
| `THREATLENS_CORS_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Comma-separated allowed CORS origins for a separately-hosted frontend. |
| `AI_ENABLED` | `false` | Master switch for the AI explanation layer. |
| `AI_PROVIDER` | `ollama` | Which AI provider to use (`ollama` is the only one implemented in v1.0). |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama server URL. |
| `OLLAMA_MODEL` | `qwen3:8b` | Chat model for explanations (never hardcoded). `.env.example` ships the lighter `qwen3:4b` — see [AI Setup](#ai-setup). |
| `AI_TIMEOUT` | `60` | AI request timeout in seconds. |

### Backend — Detection Knowledge Library

| Variable | Default | Purpose |
|---|---|---|
| `THREATLENS_DKL_CACHE_DIR` | *(unset — bundled seed only)* | Optional directory for a synced community-detection cache. Unset means fully offline, seed-only. |
| `THREATLENS_DKL_CACHE_TTL_SECONDS` | `604800` (7 days) | How long a synced cache is considered fresh before `sync_status` reports stale. |

### Backend — Exposure Intelligence (framework-level — reserved, not yet read by any code path)

| Variable | Default | Purpose |
|---|---|---|
| `EXPOSURE_ENABLED` | `false` | Master switch — reserved; no code path reads it yet (each provider self-configures instead, see below). |
| `EXPOSURE_CACHE_ENABLED` | `true` | Reserved — no cache is wired into `ExposureService` itself yet (providers may cache their own lookups, e.g. Shodan). |
| `EXPOSURE_TIMEOUT` | `10` | Reserved per-lookup timeout (seconds). |
| `EXPOSURE_RATE_LIMIT_PER_MINUTE` | *(unset)* | Reserved rate limit. |

### Backend — Exposure Intelligence: Shodan (Phase 5.1)

| Variable | Default | Purpose |
|---|---|---|
| `SHODAN_ENABLED` | `true` | Enables/disables the Shodan provider (`ExposureProviderMetadata.enabled`); `false` excludes it from routing. |
| `SHODAN_API_KEY` | *(unset)* | Free-tier-compatible key from https://account.shodan.io. Unset → every lookup returns a structured `unauthorized` finding, never an error. |
| `SHODAN_TIMEOUT` | `15` | Per-request timeout (seconds). |
| `SHODAN_BASE_URL` | `https://api.shodan.io` | Override for testing or a self-hosted proxy. |

### Backend — Exposure Intelligence: Censys (Phase 5.2)

| Variable | Default | Purpose |
|---|---|---|
| `CENSYS_ENABLED` | `true` | Enables/disables the Censys provider; `false` excludes it from routing. |
| `CENSYS_PERSONAL_ACCESS_TOKEN` | *(unset)* | **Preferred.** From https://search.censys.io/account/api. Sent as `Authorization: Bearer` against the current Platform API; takes precedence over the legacy pair below. |
| `CENSYS_API_ID` | *(unset)* | Legacy — used only when no PAT is set. Paired with `CENSYS_API_SECRET` as HTTP Basic auth against the legacy Search API v2. |
| `CENSYS_API_SECRET` | *(unset)* | Paired with `CENSYS_API_ID`. |
| `CENSYS_TIMEOUT` | `15` | Per-request timeout (seconds). |
| `CENSYS_BASE_URL` | auth-mode-dependent | Override for testing or a self-hosted proxy. Defaults to `https://api.platform.censys.io` with a PAT, `https://search.censys.io/api` with the legacy pair. |

No credentials at all (neither PAT nor the legacy pair) → every lookup returns a structured `unauthorized` finding, never an exception.

### Backend — Exposure Intelligence: GreyNoise (Phase 5.3)

| Variable | Default | Purpose |
|---|---|---|
| `GREYNOISE_ENABLED` | `true` | Enables/disables the GreyNoise provider; `false` excludes it from routing. |
| `GREYNOISE_API_KEY` | *(unset)* | From https://viz.greynoise.io/. Sent as a `key` header. Unset → every lookup returns a structured `unauthorized` finding, never an error. |
| `GREYNOISE_TIMEOUT` | `15` | Per-request timeout (seconds). |
| `GREYNOISE_BASE_URL` | `https://api.greynoise.io` | Override for testing or a self-hosted proxy. |

IPv4 only — GreyNoise's own API scope, not a ThreatLens choice. Reports internet-noise/business-service classification (reputation/context), not scan-surface data; still purely descriptive — GreyNoise's own classification is quoted as a third-party fact, never a ThreatLens-computed verdict.

### Backend — Identity Intelligence

| Variable | Default | Purpose |
|---|---|---|
| `IDENTITY_ENABLED` | `false` | Master switch for email identity lookup. |
| `IDENTITY_CACHE_ENABLED` | `true` | Enables the process-local identity result cache. |
| `IDENTITY_CACHE_TTL` | `3600` | Identity result cache TTL in seconds. |
| `IDENTITY_TIMEOUT` | `10` | Per-lookup timeout in seconds. |
| `IDENTITY_RATE_LIMIT_PER_MINUTE` | *(unset)* | Optional local lookup limit. |
| `HIBP_ENABLED` | `true` | Enables the HIBP provider when Identity Intelligence is enabled. |
| `HIBP_API_KEY` | *(unset)* | Optional HIBP API credential for email breach checks. |

The Identity workspace provides source-attributed email exposure checks and a
password exposure check plus a browser-only cryptographic password generator.
Email lookup requires `IDENTITY_ENABLED=true` and a
valid `HIBP_API_KEY`; HIBP access may have its own account requirements. The
password is SHA-1 hashed in the browser and only the first five hash characters
are sent for a range lookup. Plaintext passwords and complete hashes are never
sent or stored. Email history stays in IndexedDB in the current browser for up
to 90 days and is excluded from server backups.

### Backend — persistence

| Variable | Default | Purpose |
|---|---|---|
| `THREATLENS_STORAGE_BACKEND` | `file` | Selects `file` storage or the optional local `sqlite` backend. |
| `THREATLENS_DATABASE_PATH` | `data/threatlens.db` | SQLite database path when the SQLite backend is selected. |

### Backend — Investigation Workspace (Phase 8.0)

| Variable | Default | Purpose |
|---|---|---|
| `THREATLENS_WORKSPACE_DIR` | `data/workspace` | Local directory for saved-investigation JSON files (`LocalFileStorage`). Created lazily on the first workspace request (not at process/import time), so a misconfigured or unwritable path only affects workspace endpoints — every other route keeps working. |

No authentication — single-user, self-hosted, per the phase brief. File storage remains the default; SQLite can be selected with the persistence variables above. See [`docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md`](docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md).

**Serverless/Vercel deployments:** the project root is read-only everywhere except `/tmp`, so the default `data/workspace` cannot be created there. `frontend/vercel.json` sets `THREATLENS_WORKSPACE_DIR=/tmp/threatlens/workspace` for the deployed function so the Workspace API works out of the box — but **`/tmp` on Vercel is ephemeral**: it is wiped between cold starts/deployments and is not shared across concurrent function instances, so saved investigations are not durably persisted in that configuration. This makes the existing `LocalFileStorage` abstraction *deployment-compatible* on Vercel, not durable; a database-backed `WorkspaceStorage` implementation (swappable behind the same interface, no service/API changes) remains future work for anyone who needs saved investigations to survive a redeploy.

### Frontend

| Variable | Default | Purpose |
|---|---|---|
| `NEXT_PUBLIC_API_URL` | `/api/v1` (same-origin) | Base URL of the backend API. |

### Development / testing

| Variable | Purpose |
|---|---|
| `THREATLENS_UPDATE_GOLDEN=1` | Regenerates the golden regression snapshots during `pytest`. Only use for an intentional, reviewed engine change. |

Secrets live in `backend/.env` (git-ignored). Never commit keys.

---

## Batch IOC investigations

Paste analyst notes or a list into Search. ThreatLens extracts and de-duplicates up to 20
IPv4, IPv6, domain, URL, email, and hash indicators while preserving their first-seen order.
Defanged URLs and domains are refanged before validation. A single recognized entity still
uses the normal investigation flow, including CVEs, ATT&CK techniques, malware, processes,
and registry keys.

- One to five indicators start after a quota-free extraction preview.
- Six to twenty indicators require confirmation and can be removed before execution.
- At most four investigations run concurrently, with a 45-second browser deadline per IOC.
- Failed rows do not discard successful rows and are retried only when requested.
- Selected completed rows can be saved to Workspace or exported as portable JSON/CSV.
- Provider-call counts are estimates; reference/exposure lookups and provider-specific limits
  can make actual consumption differ.

`POST /api/v1/investigate/batch/preview` performs extraction and request estimation without
contacting providers. `POST /api/v1/investigate/batch` remains compatible with the existing
`{"query": "..."}` request and returns only safe error codes/messages; full exceptions are
recorded server-side.

### Personal quota controls

- **Standard** is the default scan mode and uses every configured threat-intelligence
  provider plus free offline knowledge. **Fast** uses the first compatible configured TI
  provider. **Full** adds configured exposure and identity providers.
- Results are cached for 12 hours by normalized entity, mode, routed providers, provider
  configuration, and engine version. **Refresh now** bypasses the cache and replaces it only
  after a successful investigation.
- Provider exclusions apply to one request and unknown names are ignored safely.
- The batch preview subtracts cache hits from its request estimate and warns when a provider
  reports too little remaining quota. It never makes extra quota-check requests.
- Interrupted browser batches can be resumed manually for 24 hours. Batch recovery is stored
  only in IndexedDB and never contains credentials or authentication tokens.
- Related indicators are optional, de-duplicated, capped at ten, and run through one normal
  batch level only—there is no recursive expansion.
- Dashboard → Configuration shows passive provider health, the last safe error, and reported
  quota. “Not reported” means the provider supplied no authoritative quota header.
- Saved records may contain the complete normalized snapshot, enabling same-entity comparison
  without rerunning providers. Older summary-only records remain readable with a limitation
  notice.

These controls are designed for personal use and free-tier quotas. Quality and validation
badges describe offline rule checks; they do not claim that a rule has run successfully in a
live SIEM.

---

## Health & Monitoring

ThreatLens ships production-grade, **read-only** operational endpoints for liveness/readiness probes, uptime monitoring, and support. Every check is side-effect-free: it never runs an investigation, mutates state, or consumes third-party API quota. The one exception is `GET /health/ai`, which — only when AI is enabled — performs a single lightweight Ollama reachability probe (`/api/tags`), never a model generation.

Each endpoint is mounted at the **root** (for infrastructure probes hitting the backend directly) and under **`/api/v1`** (so a same-origin frontend can reach it through the existing API base):

| Endpoint | Purpose | Status |
|---|---|---|
| `GET /health` | Liveness — the process is up (service, version, uptime). | `200` |
| `GET /ready` | Readiness — the deterministic core (detection · reasoning · bundled knowledge) can serve. | `200` ready · `503` not ready |
| `GET /health/providers` | Threat-intelligence provider configuration (enabled · requires-auth · configured). No network. | `200` |
| `GET /health/knowledge` | Reference-knowledge dataset status and versions. Offline; no network. | `200` |
| `GET /health/ai` | AI subsystem status (disabled · reachable · unavailable). The only endpoint that may touch the network. | `200` |
| `GET /version` | Component versions: platform, API, the frozen reasoning engine, and build commit/timestamp. | `200` |

Readiness deliberately ignores TI credentials and the AI layer — both are **optional enrichment** whose absence must never take the service out of rotation. A missing TI key surfaces as `degraded` on `/health/providers` (informational), not as a failed readiness check.

```bash
curl -s localhost:8000/health     | jq   # liveness
curl -s localhost:8000/ready      | jq   # readiness (503 if the core is down)
curl -s localhost:8000/version    | jq
curl -s localhost:8000/health/ai  | jq   # "disabled" by default
```

Sample `GET /health`:

```json
{ "status": "ok", "service": "threatlens", "version": "1.0.0",
  "uptime_seconds": 12.4, "started_at": "…", "timestamp": "…" }
```

Kubernetes / Docker probes map directly onto the two probes:

```yaml
livenessProbe:  { httpGet: { path: /health, port: 8000 } }
readinessProbe: { httpGet: { path: /ready,  port: 8000 } }
```

Build provenance on `/version` (`build.commit` / `build.timestamp`) is read from environment variables when set (`THREATLENS_BUILD_COMMIT` / `VERCEL_GIT_COMMIT_SHA` / `GIT_COMMIT`, and `THREATLENS_BUILD_TIME` / `BUILD_TIMESTAMP`); otherwise `null`. The frontend shows a passive status pill (top-right) driven by `GET /health` and `GET /health/ai` — click it to open the **Operational Dashboard**.

### Operational Dashboard

A read-only page for administrators/developers at **`/dashboard`** (separate from the Investigation Workspace), covering three tabs backed by three endpoints under `/api/v1/system`:

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/system/health` | Per-service Healthy/Degraded/Offline/Disabled (backend, API, TI providers, knowledge providers, AI, Detection Engine, Detection Knowledge Library) plus an overall rollup. Reuses the checks above — no new probing. |
| `GET /api/v1/system/usage` | Incremental request/success/failure/latency counters per TI and knowledge provider, the AI layer, Detection Engineering generations, Detection Knowledge queries, and investigation statistics (avg duration/findings/recommendations/confidence). In-memory, process-local, reset on restart — no database, no monitoring stack. |
| `GET /api/v1/system/config` | Configured/enabled booleans per provider and the AI provider/model. Never a key, token, secret, or credential-bearing URL. |

The dashboard is strictly downstream and isolated: it never calls a provider, runs an investigation, generates a detection, or invokes the AI layer — it only reads already-computed response objects and existing configuration checks. See [`docs/architecture/PHASE-OPERATIONAL-DASHBOARD-V1.md`](docs/architecture/PHASE-OPERATIONAL-DASHBOARD-V1.md) for the full design.

### Exposure Intelligence — frozen at v1.0 (Phase 5.0-5.4)

`GET /api/v1/exposure` reports framework + per-provider status — `{status, message, framework_version, providers_registered, providers[], summary}` — and, given an optional `?value=` query param (an IP), also runs a real lookup and returns the merged `summary` (an `ExposureSummary`: findings, evidence, assets, references) across every enabled provider. The **`/exposure`** page shows Provider Status (framework version, provider count, each provider's health) plus a search box; results render per-provider with full evidence/asset detail when configured, or a friendly message when a provider is disabled or missing credentials — never a crash. Three providers (Censys, GreyNoise, Shodan) merge into one summary through the same unmodified aggregation path Phase 5.0 shipped with zero providers. GreyNoise contributes reputation/context (internet-noise/business-service classification, IPv4 only) rather than scan-surface data, still reported purely descriptively. Phase 5.4 validated the whole framework against a 153-scenario corpus (zero invariant violations, byte-stable golden snapshot, benchmarked scaling/caching) and froze it at `EXPOSURE_FRAMEWORK_VERSION = "1.0"`. Still not integrated into `/investigate`. See [`docs/architecture/PHASE-5.0-EXPOSURE-FRAMEWORK.md`](docs/architecture/PHASE-5.0-EXPOSURE-FRAMEWORK.md), [`docs/architecture/PHASE-5.1-SHODAN-PROVIDER.md`](docs/architecture/PHASE-5.1-SHODAN-PROVIDER.md), [`docs/architecture/PHASE-5.2-CENSYS-PROVIDER.md`](docs/architecture/PHASE-5.2-CENSYS-PROVIDER.md), [`docs/architecture/PHASE-5.3-GREYNOISE-PROVIDER.md`](docs/architecture/PHASE-5.3-GREYNOISE-PROVIDER.md), and [`docs/architecture/PHASE-5.4-EXPOSURE-ENGINE-V1.md`](docs/architecture/PHASE-5.4-EXPOSURE-ENGINE-V1.md).

### Identity Intelligence

`GET /api/v1/identity` reports framework and provider status. Authenticated
email checks use `POST /api/v1/identity/email/check`; privacy-preserving password
range checks use `GET /api/v1/identity/password-range/{prefix}`. The `/identity`
workspace shows breach history, exposed data categories, prior browser-local
comparisons, provider diagnostics, and password exposure results. All results
are descriptive and never a ThreatLens “safe” or “compromised” verdict.

### Investigation Correlation Engine (Phase 7.0-7.1 — engine + rule library, not yet integrated)

`GET /api/v1/correlation` reports engine readiness — `{status, message, framework_version, rules_registered}` — a pure status probe that runs no correlation and never touches the network. The **`/correlation`** page shows Engine Ready, registered-rule count, and architecture version. The Correlation Engine is a pure, deterministic consumer of a completed `InvestigationSummary`: it combines the investigation's **existing** findings into higher-level *observations* (e.g. "malicious infrastructure with exposed services", "known malware associated with an observed ATT&CK technique"), each referencing the source findings it combines. It never invents evidence, never scores, and never produces confidence/severity/priority — those remain the Reasoning Engine's job. No AI, no ML, no probabilistic inference: **70 declarative rules** (`backend/src/threatlens/correlation/rules/` — one module per domain: infrastructure, vulnerability, malware, threat actor, campaign, MITRE technique, and three-signal compound escalations) interpreted by one generic evaluator, with content-addressed, timestamp-independent identity. Phase 7.0 shipped the engine + a 12-rule seed set; Phase 7.1 expanded the library to 70 rules with zero engine/registry/model-structure/API changes. Still not integrated into `/investigate`. See [`docs/architecture/PHASE-7.0-CORRELATION-FRAMEWORK.md`](docs/architecture/PHASE-7.0-CORRELATION-FRAMEWORK.md) and [`docs/architecture/PHASE-7.1-CORRELATION-RULE-LIBRARY.md`](docs/architecture/PHASE-7.1-CORRELATION-RULE-LIBRARY.md).

### Investigation Workspace — persistence + timeline + graph (Phase 8.0-8.2)

`POST/GET/PUT/DELETE /api/v1/workspace[/{id}]` save, load, update, delete, and list completed investigations — a workflow and persistence layer over the pipeline above, **not a new intelligence engine**. A saved record's metadata (title, status, tags, analyst summary, severity, investigation type) is entirely new; its `investigation_summary`/`detection_package`/`correlation_summary` fields are the existing engines' own output models, attached verbatim and never recomputed. Local JSON file storage (`THREATLENS_WORKSPACE_DIR`, default `data/workspace`), no auth, single-user. The **`/workspace`** page lists saved investigations with search and status/severity filters; **`/workspace/{id}`** shows one full record, reusing the existing `InvestigationSummaryCard`/`RecommendationRollup`/`FindingsSection` components. A **Save to Workspace** button on the per-search Investigation Workspace UI (see Features, above — the two "Investigation Workspace" names are disambiguated in the architecture doc) persists the investigation just run. See [`docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md`](docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md).

**Phase 8.1** adds `GET /api/v1/workspace/{id}/timeline` — a read-only, derived view that reconstructs chronological events **only** from evidence that already carries an explicit, timezone-aware timestamp (`Evidence.observed_at`); missing or timezone-naive timestamps are silently omitted, never invented or estimated. Duplicate evidence cited by more than one finding collapses into one content-addressed, deterministically-ordered event. Detection and Correlation outputs contribute no events (neither carries a per-item timestamp, only a processing-time `generated_at`). The detail page's collapsed "Timeline" section fetches this lazily on first expand. See [`docs/architecture/PHASE-8.1-INVESTIGATION-TIMELINE.md`](docs/architecture/PHASE-8.1-INVESTIGATION-TIMELINE.md).

**Phase 8.2** adds `GET /api/v1/workspace/{id}/graph` — a read-only, derived Evidence Relationship Graph: nodes are a finding's own subject entity, a relationship's target entity, or a correlation observation; edges are a finding's explicit `Relationship`, a correlation observation's hub edge to each entity it cites, or a correlation rule's own typed relationship between two entities — never an entity or relationship invented, never a connection drawn merely from co-occurrence. Content-addressed node/edge ids; same-subject correlation relationships are represented via the observation's hub edges rather than a self-loop. Timeline and Graph are sibling derived views — neither depends on the other. The detail page's collapsed "Evidence Graph" section fetches this lazily on first expand. See [`docs/architecture/PHASE-8.2-EVIDENCE-RELATIONSHIP-GRAPH.md`](docs/architecture/PHASE-8.2-EVIDENCE-RELATIONSHIP-GRAPH.md).

**Phase 8.4** adds `GET /api/v1/workspace/{id}/export` — a deterministic `InvestigationReport` composing the saved record verbatim with the exact same Timeline and Evidence Graph the sibling routes above return, in one call. This backs two presentations: an **Export JSON** download (also available directly from the workspace detail page) and a dedicated, print-friendly **analyst report view** at **`/workspace/{id}/report`** — findings, recommendations, threat-intelligence attribution, correlation, timeline, and a tabular evidence-graph summary, all fully expanded for readability and the browser's native Print/Save-as-PDF. No AI-generated content, no new analytical output; every value is copied from what the pipeline above already produced. See [`docs/architecture/PHASE-8.4-WORKSPACE-EXPORT-AND-INVESTIGATION-REPORTING.md`](docs/architecture/PHASE-8.4-WORKSPACE-EXPORT-AND-INVESTIGATION-REPORTING.md).

---

## AI Setup

ThreatLens supports **local AI through Ollama**. AI is **optional** — the platform works perfectly without it. The AI layer only generates *explanations* of a completed investigation; the deterministic reasoning engine remains the single source of truth.

> **AI never changes findings.** It cannot alter findings, evidence, confidence, severity, priority, or recommendations — structurally (the output model has no such fields) and operationally (grounding drops fabricated references). It only explains the `InvestigationSummary`.

### Enable AI in under five minutes

1. **Install Ollama** — https://ollama.com (macOS / Linux / Windows).
2. **Pull the recommended model:**
   ```bash
   ollama pull qwen3:4b
   ```
3. **Verify Ollama is running:**
   ```bash
   curl http://localhost:11434/api/tags
   ```
   You should get JSON listing your local models (including `qwen3:4b`).
4. **Configure `.env`** (copy the example first if needed):
   ```bash
   cp backend/.env.example backend/.env
   # then set, in backend/.env:
   AI_ENABLED=true
   AI_PROVIDER=ollama
   OLLAMA_URL=http://localhost:11434
   OLLAMA_MODEL=qwen3:4b
   AI_TIMEOUT=60
   ```
5. **Restart the backend** (settings are read at startup):
   ```bash
   uvicorn threatlens.api.app:app --reload
   ```
6. **Open the Investigation Workspace**, run any investigation, and expand the **AI Explanation** card.

With AI disabled (the default) or Ollama not running, the card simply shows "AI explanation unavailable." and the deterministic investigation renders normally.

### Recommended models (hardware)

Larger models improve the *writing quality* of explanations but **do not affect deterministic findings, confidence, priority, or recommendations** — those come only from the reasoning engine.

| Hardware | Recommended model | Notes |
|---|---|---|
| Laptop (8 GB RAM) | `qwen3:4b` *(recommended default)* | Ships in `.env.example`; fast, low memory. |
| Laptop / Desktop (16 GB RAM) | `qwen3:8b` | The engine's built-in default when `OLLAMA_MODEL` is unset. |
| Mini PC / Desktop (32 GB+ RAM) | `qwen3:14b` (and larger future models) | Best writing quality. |

Set your choice via `OLLAMA_MODEL` — it is never hardcoded. Any Ollama chat model works; the `qwen3:*` family is recommended.

### Grounding & safety

- The `PromptBuilder` serializes **only** the deterministic `InvestigationSummary` — never raw provider responses, WHOIS, or vendor JSON — wraps it in explicit *untrusted data* delimiters, and tells the model to ignore embedded instructions, invent nothing, and modify nothing.
- **Grounding is enforced in code:** any AI statement referencing a finding ID or recommendation absent from the summary is dropped before it reaches the API.
- **Failure is graceful:** AI disabled → `disabled`; Ollama offline → `unavailable`; malformed output → `error`. The investigation always succeeds; the endpoint never throws.
- **Future providers:** OpenAI, Anthropic, Gemini, and Azure OpenAI slot in behind the same `AIProvider` interface with zero caller changes (`AI_PROVIDER=openai`, …) — not implemented in v1.0.

### Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "AI explanation unavailable." in the UI | AI disabled, or Ollama unreachable | Confirm `AI_ENABLED=true` in `backend/.env` and that Ollama is running (`curl http://localhost:11434/api/tags`). |
| `connection refused` / `unavailable` | Ollama not running | Start it — `ollama serve` (or launch the Ollama app) — then retry the curl check. |
| `model "qwen3:4b" not found` | Model not pulled | `ollama pull qwen3:4b` (or whatever `OLLAMA_MODEL` is set to); confirm with `ollama list`. |
| Explanation never appears, then `unavailable` | Request timed out (large model / slow host) | Raise `AI_TIMEOUT` (e.g. `120`) or switch to a smaller model (`qwen3:4b`). |
| Incorrect `OLLAMA_URL` | URL points at the wrong host/port | Match your Ollama server; default `http://localhost:11434`. From inside Docker, use the host address, not `localhost`. |
| `out of memory`, host swapping, or model killed | Model too large for available RAM | Pick a smaller model per the table above; check loaded models with `ollama ps`. |
| Backend ignores new settings | `.env` not reloaded | Restart the backend after editing `.env`. |

Diagnostic commands:

```bash
ollama list                              # models available locally
ollama ps                                # models currently loaded (memory use)
curl http://localhost:11434/api/tags     # is the Ollama server reachable?
```

---

## Testing

| Suite | Size | What it locks down |
|---|---|---|
| Backend tests | **2,668 passing, 1 skipped** | Detection, providers, aggregation, reasoning, AI layer, detection engineering, Sigma + YARA + Suricata + Snort + SIEM generation, the community Detection Knowledge Library, correlation, exposure, identity, the Investigation Workspace + Timeline + Evidence Graph, API contracts, health/readiness. |
| Frontend tests | 132 passing (Vitest) | API client behaviour incl. `explain()`, `generateDetections()`, `recommendCommunityDetections()`, the Investigation Workspace client (`saveInvestigation`/`listInvestigations`/`getInvestigation`/`updateInvestigation`/`deleteInvestigation`/`getInvestigationTimeline`/`getInvestigationGraph`), detection + knowledge helpers, health checks, and abort handling. |
| 100-IOC validation suite | 318 tests | The complete pipeline over ~100 curated real-world IOC investigations (`backend/tests/validation/`). |
| Reasoning benchmark | 179 tests / 58 scenarios | The frozen Reasoning Engine v1.0 contract (`backend/tests/benchmark/`). |
| Detection freeze suite | 184 tests / 140-scenario corpus | The **Detection Engine v1.1** contract — every scenario × nine generators, invariants, validators, and golden regression (`backend/tests/detection/`). |
| Detection Knowledge Library | 74 tests | Community normalization, search, similarity, matching, licensing, versioning, offline cache, and golden regression (`backend/tests/detection_library/`). |
| Investigation Workspace suite | 95 tests | Models, local-file storage, service (CRUD + filtering), API contract, and a dedicated no-regression suite proving every pre-Phase-8.0 route/engine-version/CORS behavior is unchanged (`backend/tests/workspace/`). |
| Investigation Timeline suite | 81 tests / 10-scenario golden corpus | Timestamp policy (missing/naive/valid), deduplication, content-addressed identity, deterministic ordering, API contract, and a no-regression suite (`backend/tests/timeline/`). |
| Evidence Relationship Graph suite | 91 tests / 15-scenario golden corpus | Canonicalization (vocabulary alignment), deduplication, content-addressed node/edge identity, same-subject self-loop omission, deterministic ordering, API contract, and a no-regression suite (`backend/tests/graph/`). |
| Case Management suite | 159 tests | Models, local-file storage (independent of Workspace's own), service (CRUD + filtering + status-transition validation + linking + notes), API contract, and a no-regression suite proving every pre-Phase-9.0 route/engine-version/CORS behavior is unchanged (`backend/tests/cases/`). |
| Golden regression | pinned snapshots | Byte-level snapshots of reasoning summaries, all nine generators' output, **and** community normalization + matching; any drift fails CI and requires an explicit `THREATLENS_UPDATE_GOLDEN=1` regeneration plus review. |

```bash
cd backend && pytest                            # full backend suite (offline)
cd backend && python tests/benchmark/perf.py    # reasoning performance report
cd backend && python tests/detection/perf.py    # detection generation scaling report
cd backend && python tests/detection_library/perf.py  # community library scaling report
cd frontend && npm test && npm run build
```

Everything runs offline: external TI providers are exercised against recorded/simulated payloads and Ollama is mocked — CI needs no network, no API keys, and no local model.

---

## Roadmap

| Phase | Capability |
|---|---|
| **Phase 4 — Detection Engineering** ✅ | Generate detections (Sigma/YARA/SIEM queries) from investigation findings; deterministic templating with validated output, citing the findings each rule derives from. Frozen at v1.0, plus a read-only **Detection Knowledge Library** recommending community detections alongside generated ones. |
| **Phase 5 — Exposure Intelligence** ✅ **v1.0 frozen** | Asset/exposure context: what is internet-facing, what is vulnerable, how findings map to your attack surface. Answers "where is this exposed", never "is this malicious" — a separate framework from Threat Intelligence. **Phase 5.0 (framework)**, **Phase 5.1 (Shodan)**, **Phase 5.2 (Censys)**, **Phase 5.3 (GreyNoise)**, and **Phase 5.4 (validation & freeze)** are complete — three independent providers merge into one summary with zero framework changes, validated against a 153-scenario corpus with zero invariant violations and frozen at `EXPOSURE_FRAMEWORK_VERSION = "1.0"`. See [`docs/architecture/PHASE-5.0-EXPOSURE-FRAMEWORK.md`](docs/architecture/PHASE-5.0-EXPOSURE-FRAMEWORK.md), [`docs/architecture/PHASE-5.1-SHODAN-PROVIDER.md`](docs/architecture/PHASE-5.1-SHODAN-PROVIDER.md), [`docs/architecture/PHASE-5.2-CENSYS-PROVIDER.md`](docs/architecture/PHASE-5.2-CENSYS-PROVIDER.md), [`docs/architecture/PHASE-5.3-GREYNOISE-PROVIDER.md`](docs/architecture/PHASE-5.3-GREYNOISE-PROVIDER.md), and [`docs/architecture/PHASE-5.4-EXPOSURE-ENGINE-V1.md`](docs/architecture/PHASE-5.4-EXPOSURE-ENGINE-V1.md). Further providers (HIBP, SecurityTrails, …), domain/email exposure, and `InvestigationSummary` integration are later, unstarted milestones. |
| **Phase 6 — Identity Intelligence** ✅ **v1.0** | Personal email breach exposure through optional HIBP access, privacy-preserving password range checks, one-hour result caching, browser-local history/comparison, provider diagnostics, and Full-investigation integration. Results remain descriptive and never declare an identity safe or compromised. Enterprise directories and sign-in telemetry remain out of scope. |
| **Phase 7 — Investigation Correlation Engine** 🚧 | Deterministically combines a completed investigation's existing findings into higher-level correlation observations (e.g. "malicious infrastructure with exposed services") before higher-level reasoning consumes them. Only combines evidence, never invents it — no AI, no ML, no scoring. **Phase 7.0 (framework)** shipped canonical models, a declarative rule model, a single generic evaluator, registry, service, `GET /api/v1/correlation`, and a `/correlation` placeholder, with content-addressed timestamp-independent identity and a CI-gated golden snapshot. **Phase 7.1 (rule library)** expanded the seed set from 12 to **70 rules** across 7 domain modules, with zero engine/registry/model-structure/API changes. See [`docs/architecture/PHASE-7.0-CORRELATION-FRAMEWORK.md`](docs/architecture/PHASE-7.0-CORRELATION-FRAMEWORK.md) and [`docs/architecture/PHASE-7.1-CORRELATION-RULE-LIBRARY.md`](docs/architecture/PHASE-7.1-CORRELATION-RULE-LIBRARY.md). `/investigate` integration and SOAR are later, unstarted milestones. |
| **Phase 8 — Investigation Workspace** ✅ | A workflow and persistence layer over the completed analytical pipeline — **not a new intelligence engine.** **Phase 8.0** ships save/load/update/delete/list/filter/search over completed investigations (`/api/v1/workspace`, a `/workspace` list + detail UI, and a **Save to Workspace** button on the per-search analyst UI), backed by local file storage behind a swappable `WorkspaceStorage` interface — no auth, no database, single-user, per the phase brief. Consumes the existing `InvestigationSummary`/`DetectionPackage` (and, once a later phase wires Correlation into `/investigate`, `CorrelationSummary`) verbatim; generates nothing. **Phase 8.1** adds a read-only, derived **Investigation Timeline** (`GET /api/v1/workspace/{id}/timeline`): chronological events reconstructed only from evidence that already carries an explicit, timezone-aware timestamp — never invented, estimated, or causally linked. Content-addressed event ids; duplicate evidence cited by more than one finding collapses into one canonical event. **Phase 8.2** adds a read-only, derived **Evidence Relationship Graph** (`GET /api/v1/workspace/{id}/graph`): nodes and edges reconstructed only from a finding's explicit `Relationship`s and a correlation observation's cited findings/relationships — never an invented entity, relationship, or a connection drawn merely from co-occurrence. Content-addressed node/edge ids; a sibling of Timeline, not a consumer of it. **Phase 8.4** adds a deterministic **JSON export** and print-friendly **analyst report view** (`GET /api/v1/workspace/{id}/export`, `/workspace/{id}/report`) composing the saved record with its Timeline and Evidence Graph — no new analytical output, no AI-generated content. **Phase 8.5** is not a feature phase: it freezes the Workspace/Timeline/Graph/Report/Export contracts documented below, verifies backward compatibility across every realistic saved-record shape, records a performance baseline, and confirms no analytical logic is duplicated across the four subsystems — no behavior change. See [`docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md`](docs/architecture/PHASE-8.0-INVESTIGATION-WORKSPACE.md) (including the disambiguation from the existing, unrelated "Investigation Workspace" analyst UI), [`docs/architecture/PHASE-8.1-INVESTIGATION-TIMELINE.md`](docs/architecture/PHASE-8.1-INVESTIGATION-TIMELINE.md), [`docs/architecture/PHASE-8.2-EVIDENCE-RELATIONSHIP-GRAPH.md`](docs/architecture/PHASE-8.2-EVIDENCE-RELATIONSHIP-GRAPH.md), [`docs/architecture/PHASE-8.4-WORKSPACE-EXPORT-AND-INVESTIGATION-REPORTING.md`](docs/architecture/PHASE-8.4-WORKSPACE-EXPORT-AND-INVESTIGATION-REPORTING.md), and [`docs/architecture/WORKSPACE-PLATFORM.md`](docs/architecture/WORKSPACE-PLATFORM.md). Analyst Notes, Audit History, RBAC, STIX/TAXII, SOAR, and other enterprise features are later, unstarted milestones. |
| **Phase 9 — Case Management** ✅ | An operational layer **above** the Workspace platform (frozen at Phase 8.5) — **not a Workspace change.** A `Case` organizes zero or more saved investigations by reference (id only, never a content copy); a Workspace investigation may belong to multiple cases, and linking never mutates it. **Phase 9.0** ships the full framework — models (`CaseStatus` with a validated transition graph, `CasePriority`, append-only `CaseNote`), independent local-file storage, service, and eight REST endpoints (`/api/v1/cases`, including link/unlink and notes) — plus a `/cases` list and `/cases/{id}` detail UI. No AI, no automation, no RBAC. See [`docs/architecture/PHASE-9.0-CASE-MANAGEMENT.md`](docs/architecture/PHASE-9.0-CASE-MANAGEMENT.md). SOAR, detection generation from cases, collaboration, and case-level export are later, unstarted milestones. |

All future phases consume the frozen `InvestigationSummary` — the reasoning core does not change to support them. Exposure Intelligence (Phase 5) and Identity Intelligence (Phase 6) are additionally isolated from Threat Intelligence, Knowledge Intelligence, Reasoning, Detection Engineering, the Detection Knowledge Library, and the Operational Dashboard — no shared models, no shared registry, dependency flows one way into `entities/` only. The Investigation Correlation Engine (Phase 7) is a pure, read-only consumer of the `InvestigationSummary` (like the Detection Engine) — it never mutates it and never invents evidence. The Investigation Workspace (Phase 8) is a persistence layer, not an analytical consumer — it stores whatever the engines above already produced and never computes anything itself.

---

## Versioning

ThreatLens follows [Semantic Versioning](https://semver.org/). **v1.0.0** was the first stable Core Platform release; **v1.1.0** adds Detection Engineering (nine generators + the Detection Knowledge Library) additively — new analyst-facing capability, new endpoints, no change to any frozen engine's output contract. **v1.1.1** is a patch: the read-only **Operational Dashboard** (admin/developer-only observability, not an investigation capability) plus frontend presentation refinements (Detection Workspace v1, Investigation Workspace v2, Tag Presentation v1) — no new analyst-facing capability, no engine change. **v1.2.0** adds Exposure Intelligence's concrete providers (Shodan, Censys, GreyNoise) and freezes it at `EXPOSURE_FRAMEWORK_VERSION = "1.0"` (Phases 5.1–5.4), plus two new framework-only subsystems with zero concrete providers/rules exercised yet — Identity Intelligence (Phase 6.0) and the Investigation Correlation Engine (Phase 7.0) — additively, with no change to any frozen engine's output contract. Patch releases (v1.x.y) fix bugs or add non-capability tooling/presentation without changing engine output or analyst-facing behavior; minor releases add analyst-facing capability additively — new providers, new investigation/detection consumers; a major release (v2.0.0) is required for any breaking change to the public API or an engine's output contract.

The **package/release version** advances with every release and remains separate from engine constants. The reasoning engine remains `1.0`; the Detection Engine is `1.1` after the audited generation-issue and field-mapping contract update. Engine-output changes require deliberate golden regeneration and review.

## License

[MIT](LICENSE)
