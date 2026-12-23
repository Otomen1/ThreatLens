"""Bounded, passive activity brief from the existing source-metadata index."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING
from urllib.parse import quote

from pydantic import BaseModel

from .queries import database_backed, epoch, field, run
from .workflow import RecordKind, references

if TYPE_CHECKING:
    from .storage import FeedStorage

KINDS: tuple[RecordKind, ...] = ("news", "vulnerability", "ioc")
SAMPLE_LIMIT = 3


class ActivityItem(BaseModel):
    kind: RecordKind
    id: str
    title: str
    source: str
    activity_at: datetime
    href: str


class ActivityGroup(BaseModel):
    total: int = 0
    items: tuple[ActivityItem, ...] = ()


class Highlights(BaseModel):
    topics: dict[str, int] = {}
    regions: dict[str, int] = {}
    published_cves: int = 0
    zero_days: int = 0
    ioc_activity: int = 0


class FeedActivity(BaseModel):
    daily: Highlights
    changes: Highlights
    since: datetime | None
    window_start: datetime
    generated_at: datetime
    limited: bool = False
    groups: dict[RecordKind, ActivityGroup]


def _item(
    kind: RecordKind, record_id: str, title: str, source: str, when: datetime
) -> ActivityItem:
    prefix = {"news": "", "vulnerability": "vulnerabilities/", "ioc": "ioc-reports/"}[kind]
    return ActivityItem(
        kind=kind,
        id=record_id,
        title=title,
        source=source,
        activity_at=when,
        href=f"/threat-feed/{prefix}{quote(record_id, safe='')}",
    )


def activity(
    storage: FeedStorage, since: datetime | None, *, now: datetime | None = None
) -> FeedActivity:
    now = now or datetime.now(UTC)
    if since is not None and (since.tzinfo is None or since.utcoffset() is None):
        raise ValueError("Visit timestamps must include a timezone.")
    if since is not None and since > now:
        raise ValueError("Visit timestamps must not be in the future.")
    cutoff = now - timedelta(days=30)
    start = max(since, cutoff) if since else now
    groups = {kind: ActivityGroup() for kind in KINDS}
    daily = Highlights()
    changes = Highlights()
    yesterday = now - timedelta(hours=24)
    if database_backed(storage):
        from ..ioc_feed.storage import get_storage

        get_storage(storage)  # Existing one-time reference backfill, never collection.
        title, source = field(storage, "title"), field(storage, "source")
        topic, region = field(storage, "topic"), field(storage, "region")
        published = epoch(storage, field(storage, "published_at"))
        postgres = storage.psycopg is not None
        reports = (
            "jsonb_array_elements(v.payload->'reports')"
            if postgres
            else "json_each(v.payload,'$.reports')"
        )
        reported = epoch(storage, field(storage, "published_at", "e.value"))
        zero = field(storage, "zero_day", "e.value")
        truth = "'true'" if postgres else "1"
        # Both windows share one bounded read with the original visit samples.
        rows = run(
            storage,
            "WITH matched AS (SELECT kind,id,activity_epoch,payload FROM "
            "threat_feed_read_references WHERE kind IN ('news','vulnerability','ioc') "
            "AND activity_epoch>? AND activity_epoch<=?), ranked AS (SELECT "
            f"kind,id,{title} AS title,{source} AS source,activity_epoch,"
            "COUNT(*) OVER(PARTITION BY kind) AS total,ROW_NUMBER() OVER("
            "PARTITION BY kind ORDER BY activity_epoch DESC,id DESC) AS n FROM matched) "
            ", periods(label,lo,hi) AS (VALUES ('daily',CAST(? AS double precision),"
            "CAST(? AS double precision)),('changes',CAST(? AS double precision),"
            "CAST(? AS double precision))) "
            "SELECT kind,id,title,source,activity_epoch,total FROM ranked WHERE n<=? "
            "UNION ALL SELECT label,'news'," + topic + "," + region + ",0,COUNT(*) "
            "FROM threat_feed_items CROSS JOIN periods WHERE published_epoch>lo "
            "AND published_epoch<=hi GROUP BY 1,3,4 "
            "UNION ALL SELECT label,'ioc','','',0,COUNT(*) FROM "
            "threat_feed_read_references CROSS JOIN periods WHERE kind='ioc' "
            "AND activity_epoch>lo AND activity_epoch<=hi GROUP BY label "
            "UNION ALL SELECT label,'cve','','',0,COUNT(*) FROM "
            "threat_feed_vulnerabilities CROSS JOIN periods WHERE activity_epoch>lo "
            f"AND {field(storage, 'cve_id')} IS NOT NULL AND {published}>lo "
            f"AND {published}<=hi GROUP BY label "
            "UNION ALL SELECT label,'zero','','',0,COUNT(*) FROM "
            "threat_feed_vulnerabilities v CROSS JOIN periods WHERE activity_epoch>lo "
            f"AND EXISTS(SELECT 1 FROM {reports} e WHERE {zero}={truth} "
            f"AND {reported}>lo AND {reported}<=hi) GROUP BY label "
            "ORDER BY 1,5 DESC,2 DESC",
            [
                start.timestamp(),
                now.timestamp(),
                yesterday.timestamp(),
                now.timestamp(),
                start.timestamp(),
                now.timestamp(),
                SAMPLE_LIMIT,
            ],
        )
        for label, metric, name, area, _, count in rows:
            if label not in ("daily", "changes"):
                continue
            summary = daily if label == "daily" else changes
            if metric == "news":
                summary.topics[name] = summary.topics.get(name, 0) + count
                summary.regions[area] = summary.regions.get(area, 0) + count
            elif metric == "ioc":
                summary.ioc_activity = count
            elif metric == "cve":
                summary.published_cves = count
            elif metric == "zero":
                summary.zero_days = count
        for kind in KINDS:
            selected = [row for row in rows if row[0] == kind]
            groups[kind] = ActivityGroup(
                total=int(selected[0][5]) if selected else 0,
                items=tuple(
                    _item(kind, r[1], r[2], r[3], datetime.fromtimestamp(r[4], UTC))
                    for r in selected
                ),
            )
    else:
        from ..ioc_feed.storage import get_storage

        news = storage.list_items()
        vulns = storage.list_vulnerabilities()
        reports_list = get_storage(storage).snapshot(query="", vendor="", kind="", cutoff=cutoff)
        for summary, after in ((daily, yesterday), (changes, start)):
            for item in news:
                if after < item.published_at <= now:
                    summary.topics[item.topic] = summary.topics.get(item.topic, 0) + 1
                    summary.regions[item.region] = summary.regions.get(item.region, 0) + 1
            for vuln in vulns:
                if vuln.cve_id and vuln.published_at and after < vuln.published_at <= now:
                    summary.published_cves += 1
                if any(r.zero_day and after < r.published_at <= now for r in vuln.reports):
                    summary.zero_days += 1
            summary.ioc_activity = sum(
                after < report.activity_at <= now for report, _items in reports_list
            )
        records = references(storage) if since else []
        for kind in KINDS:
            matched = sorted(
                (r for r in records if r.kind == kind and start < r.activity_at <= now),
                key=lambda r: (r.activity_at, r.id),
                reverse=True,
            )
            groups[kind] = ActivityGroup(
                total=len(matched),
                items=tuple(
                    _item(r.kind, r.id, r.title, r.source, r.activity_at)
                    for r in matched[:SAMPLE_LIMIT]
                ),
            )
    return FeedActivity(
        daily=daily,
        changes=changes,
        since=since,
        window_start=start,
        generated_at=now,
        limited=since is not None and since < cutoff,
        groups=groups,
    )
