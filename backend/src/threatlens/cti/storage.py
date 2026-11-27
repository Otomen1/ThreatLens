"""Operation-scoped connections and serialized CTI read/modify/write transactions."""

from __future__ import annotations

import copy
import importlib
import json
import os
import re
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import closing, contextmanager
from pathlib import Path
from threading import RLock
from typing import Any

from .models import Category, CollectionRun, MonitorState, Post, PostPage, Source, utcnow
from .sources import candidates

SCHEMA = (
    "CREATE TABLE IF NOT EXISTS cti_state (id text PRIMARY KEY,owner_id text NOT NULL,"
    "payload text NOT NULL)",
    "CREATE TABLE IF NOT EXISTS cti_sources (id text PRIMARY KEY,owner_id text NOT NULL,"
    "payload text NOT NULL)",
    "CREATE TABLE IF NOT EXISTS cti_runs (id text PRIMARY KEY,owner_id text NOT NULL,"
    "provider_run_id text UNIQUE,started_epoch double precision NOT NULL,payload text NOT NULL)",
    "CREATE INDEX IF NOT EXISTS cti_runs_owner ON cti_runs(owner_id,started_epoch DESC)",
    "CREATE TABLE IF NOT EXISTS cti_posts (id text PRIMARY KEY,owner_id text NOT NULL,"
    "platform text NOT NULL DEFAULT 'x',external_id text NOT NULL,"
    "published_epoch double precision NOT NULL,category text NOT NULL,username text NOT NULL,"
    "priority text NOT NULL,verification text NOT NULL,malaysia integer NOT NULL,"
    "is_read integer NOT NULL,bookmarked integer NOT NULL,content_hash text NOT NULL,"
    "search_text text NOT NULL,payload text NOT NULL,UNIQUE(platform,external_id))",
    "CREATE INDEX IF NOT EXISTS cti_posts_filters ON cti_posts"
    "(owner_id,category,published_epoch DESC,id)",
    "CREATE INDEX IF NOT EXISTS cti_posts_source ON cti_posts(owner_id,username,published_epoch)",
    "CREATE INDEX IF NOT EXISTS cti_posts_review ON cti_posts"
    "(owner_id,verification,priority,published_epoch)",
    "CREATE INDEX IF NOT EXISTS cti_posts_saved ON cti_posts(owner_id,bookmarked,published_epoch)",
    "CREATE INDEX IF NOT EXISTS cti_posts_hash ON cti_posts(owner_id,username,content_hash)",
    "CREATE TABLE IF NOT EXISTS cti_reviews (id text PRIMARY KEY,owner_id text NOT NULL,"
    "post_id text NOT NULL REFERENCES cti_posts(id) ON DELETE CASCADE,payload text NOT NULL)",
)


class CtiMigrationRequired(RuntimeError):
    """The production database has not been initialized for CTI."""


class CtiStorage:
    def __init__(self, owner: str) -> None:
        self.owner = owner
        self.backend = os.getenv("THREATLENS_STORAGE_BACKEND", "sqlite").lower()
        if self.backend == "file":
            self.backend = "sqlite"
        self.url = os.getenv("DATABASE_URL", "")
        self.path = Path(os.getenv("THREATLENS_DATABASE_PATH", "data/threatlens.db"))
        self.guard = RLock()
        self.memory: dict[str, dict[str, str]] = {
            name: {} for name in ("state", "sources", "runs", "posts", "reviews")
        }
        self.prepared = False

    def prepare(self) -> None:
        if self.prepared:
            return
        with self.guard:
            if self.prepared:
                return
            if self.backend == "postgres":
                with self.connection() as db:
                    if not db.execute("SELECT to_regclass('cti_state')").fetchone()[0]:
                        raise CtiMigrationRequired("CTI migration required")
            elif self.backend == "sqlite":
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.connection() as db:
                    for statement in SCHEMA:
                        db.execute(statement)
            self.prepared = True

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.backend == "postgres":
            if not self.url:
                raise RuntimeError("CTI database configuration is unavailable")
            driver = importlib.import_module("psycopg")
            with driver.connect(self.url, prepare_threshold=None, connect_timeout=4) as db:
                db.execute(
                    "SELECT set_config('statement_timeout','6000',true),"
                    "set_config('lock_timeout','2000',true)"
                )
                yield db
        else:
            with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("BEGIN IMMEDIATE")
                yield db

    @contextmanager
    def transaction(self) -> Iterator[CtiTransaction]:
        self.prepare()
        if self.backend == "memory":
            with self.guard:
                before = copy.deepcopy(self.memory)
                try:
                    yield CtiTransaction(self, None)
                except BaseException:
                    self.memory = before
                    raise
        else:
            with self.connection() as db:
                if self.backend == "postgres":
                    db.execute("SELECT pg_advisory_xact_lock(748219633)")
                yield CtiTransaction(self, db)


class CtiTransaction:
    def __init__(self, storage: CtiStorage, db: Any) -> None:
        self.storage = storage
        self.db = db

    def execute(self, sql: str, values: Sequence[object] = ()) -> Any:
        if self.storage.backend == "postgres":
            sql = sql.replace("?", "%s")
        return self.db.execute(sql, tuple(values))

    def _get(self, table: str, key: str) -> str | None:
        if self.db is None:
            return self.storage.memory[table].get(key)
        row = self.execute(
            f"SELECT payload FROM cti_{table} WHERE id=? AND owner_id=?", (key, self.storage.owner)
        ).fetchone()
        return str(row[0]) if row else None

    def _put(self, table: str, key: str, payload: str) -> None:
        if self.db is None:
            self.storage.memory[table][key] = payload
        else:
            self.execute(
                f"INSERT INTO cti_{table}(id,owner_id,payload) VALUES (?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET payload=excluded.payload "
                f"WHERE cti_{table}.owner_id=excluded.owner_id",
                (key, self.storage.owner, payload),
            )

    def state(self) -> MonitorState:
        raw = self._get("state", "monitor")
        return MonitorState.model_validate_json(raw) if raw else MonitorState()

    def save_state(self, state: MonitorState) -> None:
        self._put("state", "monitor", state.model_dump_json())

    def sources(self) -> list[Source]:
        result = {item.username.lower(): item for item in candidates()}
        if self.db is None:
            rows = list(self.storage.memory["sources"].values())
        else:
            rows = [
                row[0]
                for row in self.execute(
                    "SELECT payload FROM cti_sources WHERE owner_id=? ORDER BY id LIMIT 50",
                    (self.storage.owner,),
                ).fetchall()
            ]
        for raw in rows:
            source = Source.model_validate_json(raw)
            result[source.username.lower()] = source
        return list(result.values())

    def save_source(self, source: Source) -> None:
        self._put("sources", source.username.lower(), source.model_dump_json())

    def runs(self) -> list[CollectionRun]:
        if self.db is None:
            rows = list(self.storage.memory["runs"].values())
        else:
            rows = [
                row[0]
                for row in self.execute(
                    "SELECT payload FROM cti_runs WHERE owner_id=? "
                    "ORDER BY started_epoch DESC LIMIT 2000",
                    (self.storage.owner,),
                ).fetchall()
            ]
        return sorted(
            (CollectionRun.model_validate_json(raw) for raw in rows),
            key=lambda run: run.started_at,
            reverse=True,
        )[:2000]

    def save_run(self, run: CollectionRun) -> None:
        if self.db is None:
            self.storage.memory["runs"][run.id] = run.model_dump_json()
        else:
            self.execute(
                "INSERT INTO cti_runs VALUES (?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET provider_run_id=excluded.provider_run_id,"
                "payload=excluded.payload WHERE cti_runs.owner_id=excluded.owner_id",
                (
                    run.id,
                    self.storage.owner,
                    run.provider_run_id,
                    run.started_at.timestamp(),
                    run.model_dump_json(),
                ),
            )

    def post(self, key: str) -> Post | None:
        raw = self._get("posts", key)
        return Post.model_validate_json(raw) if raw else None

    def save_post(self, post: Post, *, update: bool = False) -> bool:
        if self.db is None:
            existing = self.storage.memory["posts"]
            duplicate = post.id in existing or any(
                (prior.username.lower(), prior.content_hash)
                == (post.username.lower(), post.content_hash)
                for prior in (Post.model_validate_json(raw) for raw in existing.values())
            )
            if duplicate and not update:
                return False
            existing[post.id] = post.model_dump_json()
            return True
        if (
            not update
            and self.execute(
                "SELECT 1 FROM cti_posts WHERE owner_id=? AND username=? "
                "AND content_hash=? LIMIT 1",
                (self.storage.owner, post.username.lower(), post.content_hash),
            ).fetchone()
        ):
            return False
        sql = "INSERT INTO cti_posts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
        sql += (
            "ON CONFLICT(id) DO UPDATE SET priority=excluded.priority,"
            "verification=excluded.verification,is_read=excluded.is_read,"
            "bookmarked=excluded.bookmarked,payload=excluded.payload "
            "WHERE cti_posts.owner_id=excluded.owner_id RETURNING id"
            if update
            else "ON CONFLICT DO NOTHING RETURNING id"
        )
        row = self.execute(
            sql,
            (
                post.id,
                self.storage.owner,
                "x",
                post.external_post_id,
                post.published_at.timestamp(),
                post.category.value,
                post.username.lower(),
                post.priority,
                post.verification.value,
                int(post.malaysia_related),
                int(post.is_read),
                int(post.is_bookmarked),
                post.content_hash,
                post.text.lower(),
                post.model_dump_json(),
            ),
        ).fetchone()
        return row is not None

    def review(self, review_id: str, post_id: str, payload: dict[str, object]) -> None:
        raw = json.dumps(payload, default=str)
        if self.db is None:
            self.storage.memory["reviews"][review_id] = json.dumps(
                {"post_id": post_id, "payload": payload}, default=str
            )
        else:
            self.execute(
                "INSERT INTO cti_reviews VALUES (?,?,?,?)",
                (review_id, self.storage.owner, post_id, raw),
            )

    def page(
        self,
        *,
        page: int = 1,
        page_size: int = 20,
        category: Category | None = None,
        priority: str = "",
        verification: str = "",
        source: str = "",
        query: str = "",
        malaysia: bool = False,
        unread: bool = False,
        bookmarked: bool = False,
        since: float = 0,
    ) -> PostPage:
        filters: dict[str, object] = {"owner_id": self.storage.owner}
        if category:
            filters["category"] = category.value
        for key, value in (
            ("priority", priority),
            ("verification", verification),
            ("username", source.lower()),
        ):
            if value:
                filters[key] = value
        for key, enabled in (("malaysia", malaysia), ("bookmarked", bookmarked)):
            if enabled:
                filters[key] = 1
        if unread:
            filters["is_read"] = 0
        if self.db is None:
            items = [Post.model_validate_json(raw) for raw in self.storage.memory["posts"].values()]
            items = [
                p
                for p in items
                if (not category or p.category == category)
                and (not priority or p.priority == priority)
                and (not verification or p.verification == verification)
                and (not source or p.username.lower() == source.lower())
                and (not malaysia or p.malaysia_related)
                and (not unread or not p.is_read)
                and (not bookmarked or p.is_bookmarked)
                and p.published_at.timestamp() >= since
                and (
                    not query
                    or (
                        query.upper() in p.cves
                        if re.fullmatch(r"CVE-\d{4}-\d{4,}", query, re.I)
                        else query.lower() in p.text.lower()
                    )
                )
            ]
            items.sort(key=lambda p: (p.published_at, p.id), reverse=True)
            return PostPage(
                items=items[(page - 1) * page_size : page * page_size],
                total=len(items),
                page=page,
                page_size=page_size,
            )
        where = " AND ".join(f"{key}=?" for key in filters) + " AND published_epoch>=?"
        values: list[object] = [*filters.values(), since]
        if re.fullmatch(r"CVE-\d{4}-\d{4,}", query, re.I):
            array = (
                "jsonb_array_elements_text(CAST(payload AS jsonb)->'cves') AS cv(value)"
                if self.storage.backend == "postgres"
                else "json_each(payload,'$.cves') AS cv"
            )
            where += f" AND EXISTS(SELECT 1 FROM {array} WHERE cv.value=?)"
            values.append(query.upper())
        elif query:
            escaped = query.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where += " AND search_text LIKE ? ESCAPE '\\'"
            values.append(f"%{escaped}%")
        total = int(
            self.execute(f"SELECT COUNT(*) FROM cti_posts WHERE {where}", values).fetchone()[0]
        )
        rows = self.execute(
            f"SELECT payload FROM cti_posts WHERE {where} "
            "ORDER BY published_epoch DESC,id DESC LIMIT ? OFFSET ?",
            [*values, page_size, (page - 1) * page_size],
        ).fetchall()
        return PostPage(
            items=[Post.model_validate_json(row[0]) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
        )

    def cleanup(self) -> None:
        cutoff = utcnow().timestamp() - 90 * 86400
        if self.db is None:
            self.storage.memory["posts"] = {
                key: raw
                for key, raw in self.storage.memory["posts"].items()
                if (post := Post.model_validate_json(raw)).published_at.timestamp() >= cutoff
                or post.is_bookmarked
            }
            self.storage.memory["reviews"] = {
                key: raw
                for key, raw in self.storage.memory["reviews"].items()
                if json.loads(raw)["post_id"] in self.storage.memory["posts"]
            }
        else:
            self.execute(
                "DELETE FROM cti_posts WHERE owner_id=? AND published_epoch<? AND bookmarked=0",
                (self.storage.owner, cutoff),
            )
        billing = self.state().billing
        log_cutoff = utcnow().timestamp() - 30 * 86400
        if billing.cycle_start:
            log_cutoff = min(log_cutoff, billing.cycle_start.timestamp())
        expired = [
            run.id
            for run in self.runs()
            if run.started_at.timestamp() < log_cutoff
            and run.status in {"completed", "failed", "cancelled"}
            and run.reported_micros is not None
        ]
        for key in expired:
            if self.db is None:
                self.storage.memory["runs"].pop(key, None)
            else:
                self.execute(
                    "DELETE FROM cti_runs WHERE id=? AND owner_id=?", (key, self.storage.owner)
                )
