# Personal experience workflow

Search remains the home page. The independent Start here panels load after the
search controls, showing public feed highlights and (only when signed in) the
latest five saved investigations, counts, and observed provider issues.
Continuing saved work reads storage; it never reruns providers. The authenticated
`GET /api/v1/workspace/start-summary` fails closed when sign-in is unavailable,
returns private/no-store data, and independently reports unavailable sections.

## Choosing an interface

Select **Daybreak** from the Appearance list in the navigation bar or under
Settings → Appearance. Classic remains the default. The browser remembers the
choice under `threatlens:appearance:v1` and shares it with other tabs on the
same origin. If storage is blocked, the choice lasts until reload.

- **Search** accepts a single item or a list. Check a list expands the same
  input. Skip sources applies the existing provider exclusions.
- **Threat Feed** highlights the first matching story while keeping the complete
  list, filters, regional pages and selection controls available below it.
- **My work** groups saved investigations, cases and detection rules.
- **Tools** opens monitoring, exposure, identity, correlation, the dashboard
  and settings. Private features still require the owner session.
- The service status link sits at the bottom of the page in Daybreak.

Switching the interface does not submit a search, save a record, generate rules
or start collection. Navigation and reloading still follow the normal page
lifecycle. Save work you need to keep before leaving a page.

## Daybreak feed

News shows the first five of the latest ten matching stories. **Show more**
reveals the remaining stories from the same saved response without contacting
publishers. The oldest-first choice reverses that set of ten. Regional and
category lists still use server pagination. The artwork uses the article topic
and a few headline cues for illustration only. It never changes the category,
severity or evidence. The right column moves below the list on small screens.

Open **Filters** for search within a tab, publisher filters, saved presets and
display options. **Refresh** separates reloading saved data from collecting
from external sources. The activity brief loads independently of the article
list. On the Vulnerabilities tab, narrow screens stack the visible fields of
each record. A missing exploitation report does not establish safety.

## Investigate, save, generate, review, export

Progress reports extraction, confirmation and investigation stages with elapsed
time, not a fabricated single-search percentage. Browser cancellation and the
45-second deadline cannot guarantee an upstream provider stopped or avoided
quota consumption. Batch concurrency remains four.

The last successful single result stays visible during another request, failure,
or cancellation, labelled with its original entity. Obsolete responses cannot
replace a newer session. Retrying investigations is manual and may consume quota.

Generation is explicit and optional. Save before or after generation; the package
is included when creating a record, or attached to the known saved ID afterward.
Failed rule persistence retains the generated package for retry without another
generation request. Review links filter Detection Workspace to that record.
Validation and review counts do not imply live SIEM verification or whole-package
approval. Approved-version protections remain enforced by existing storage rules.
If an initial create response is ambiguous, inspect Workspace before allowing
another create. Rule export remains available without saving.

## Preferences and data ownership

Settings → Experience stores only validated scan mode, rule-format presentation,
compact/card view, page size and collapsed-section preferences in a versioned
browser-local record. URL filters override defaults. Reset Preferences removes
only that record; it does not remove bookmarks, identity history or saved work.
No queries, credentials, identities or provider exclusions enter this store.

- Temporary: live investigations, generated-but-unsaved rules and PoC results.
- Browser-local: preferences, bookmarks, identity history and batch recovery.
- Saved to database: explicitly saved Workspace records and Cases, using the
  configured storage adapter (PostgreSQL in production; local adapters still work).

Cache age/expiry comes from response metadata. Existing batch recovery expires
after 24 hours and identity email history after 90 days. Password checks are not
retained. Public feeds and browser-local data are excluded from personal server
backups. Settings links the separate backup/restore and local clearing controls;
there is no destructive clear-everything control.

## UI polish and list navigation

Threat Feed's pinned search header becomes compact after 96 pixels of scrolling
and expands below 64 pixels. It reserves its expanded document space, so docking
the existing side navigation does not shift the content. Its title, Search and
Saved controls remain available. Existing tables with static column headings use
a measured, non-interactive visual heading while scrolling; original table
semantics are unchanged. Copies follow horizontal scroll and disappear at the
table end and in print.

Feed, Dashboard and Identity panels use a subtle 120 ms opacity transition,
respecting reduced motion. Feed tabs preserve the previous view while the next
tab loads, clearly mark it and pause its actions. Filter chips show non-default
filters, and Reset retains the active view, investigation scope and page size.
Copy feedback keeps the ordinary button label/width stable, clears after 1.5
seconds, and announces success only after a successful clipboard write. Password
generation retains its previous copy/privacy behavior.

Workspace and Cases now keep filters in their URL; Detection Workspace also
preserves pagination. Detail Back links and browser back/forward restore list
positions after rows render, preferring an original row anchor. Recovery is
bounded to 50 in-memory entries for 30 minutes, never localStorage or IndexedDB.
Direct navigation and changed filters do not trigger old restoration. Manual
scrolling cancels pending restoration; missing anchors fall back to the stored
scroll offset. Sign-out/account changes clear private recovery entries. Recovery
never reruns intelligence providers. Workspace/Cases retain prior rows during
read failures and offer an explicit saved-data retry.

## Verification

Unit tests cover safe transport errors/cooldowns, preference validation and reset
boundaries, bounded passive start summaries and deterministic overviews.
Browser tests cover save/generate/persistence retry/review/export, retained results,
cancellation and late responses, URL precedence and preference reset.

For an already-installed local browser, set `THREATLENS_TEST_BROWSER` to its
executable path when running Playwright. CI continues to use its installed
Playwright browser by default. No new runtime dependencies or migrations are needed.
