"""Portable, versioned personal-data backup and safe merge restore."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import time
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from ...cases import Case, CaseService
from ...record_database import postgres_transaction, sqlite_transaction
from ...system import registry as metrics_registry
from ...workspace import WorkspaceInvestigation, WorkspaceService
from ..auth import owner_user_id
from .cases import get_case_service
from .workspace import get_workspace_service

router = APIRouter()
FORMAT = "threatlens-backup"
SCHEMA_VERSION = 2
MAX_BACKUP_RECORDS = 5_000
MAX_BACKUP_BYTES = 10_000_000
_history: deque[BackupHistoryEntry] = deque(maxlen=20)


class BackupBundle(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: str = FORMAT
    schema_version: int = SCHEMA_VERSION
    exported_at: datetime
    application_version: str = "1.2.0"
    owner_user_id: str | None = None
    investigations: list[WorkspaceInvestigation] = Field(
        default_factory=list, max_length=MAX_BACKUP_RECORDS
    )
    cases: list[Case] = Field(default_factory=list, max_length=MAX_BACKUP_RECORDS)
    digest: str = ""


class RestorePreview(BaseModel):
    valid: bool
    investigations: int
    cases: int
    conflicts: int
    added: int | None = None
    updated: int | None = None
    kept: int | None = None
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    legacy_confirmation_required: bool = False


class RestoreResult(BaseModel):
    investigations_added: int
    investigations_updated: int
    investigations_skipped: int
    cases_added: int
    cases_updated: int
    cases_skipped: int


class BackupTestResult(BaseModel):
    valid: bool
    digest_verified: bool
    round_trip_verified: bool
    investigations: int
    cases: int
    errors: list[str] = Field(default_factory=list)


class BackupHistoryEntry(BaseModel):
    operation: str
    status: str
    timestamp: datetime
    investigations: int = 0
    cases: int = 0


class BackupHistory(BaseModel):
    entries: list[BackupHistoryEntry]


def _record(operation: str, success: bool, investigations: int, cases: int, start: float) -> None:
    _history.appendleft(
        BackupHistoryEntry(
            operation=operation,
            status="success" if success else "failed",
            timestamp=datetime.now(UTC),
            investigations=investigations,
            cases=cases,
        )
    )
    metrics_registry.record_backup(
        operation, success=success, latency_ms=(time.perf_counter() - start) * 1000
    )


def _digest(bundle: BackupBundle, *, legacy_usage: bool = False) -> str:
    payload = bundle.model_dump(mode="json", exclude={"digest"})
    # Empty optional references did not exist in earlier v1/v2 backups.
    # Keep their original digest canonicalization while signing nonempty references.
    for case in payload["cases"]:
        if not case.get("feed_references"):
            case.pop("feed_references", None)
    if legacy_usage:
        # Before scan telemetry these fields were absent. Never ignore actual usage data.
        for record in payload["investigations"]:
            snapshot = record.get("investigation_snapshot")
            if snapshot:
                for key, default in (
                    ("provider_attempts", None),
                    ("new_requests", None),
                    ("quota_at_scan", {}),
                    ("skipped_unconfigured", []),
                ):
                    if snapshot.get(key) == default:
                        snapshot.pop(key, None)
    if bundle.schema_version == 1:
        payload.pop("owner_user_id", None)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _verified(bundle: BackupBundle) -> bool:
    return bool(bundle.digest) and (
        bundle.digest == _digest(bundle) or bundle.digest == _digest(bundle, legacy_usage=True)
    )


def _errors(bundle: BackupBundle) -> list[str]:
    errors: list[str] = []
    if bundle.format != FORMAT:
        errors.append("Unsupported backup format.")
    if bundle.schema_version not in {1, SCHEMA_VERSION}:
        errors.append("Unsupported backup schema version.")
    if bundle.schema_version == 2 and (
        not bundle.owner_user_id or bundle.owner_user_id != owner_user_id()
    ):
        errors.append("Backup ownership does not match this personal workspace.")
    if not _verified(bundle):
        errors.append("Backup integrity check failed.")
    if len(bundle.model_dump_json().encode()) > MAX_BACKUP_BYTES:
        errors.append("Backup exceeds the maximum supported size.")
    for records in (bundle.investigations, bundle.cases):
        if len({record.id for record in records}) != len(records):
            errors.append("Backup contains duplicate record IDs.")
        if any(
            record.updated_at.tzinfo is None or record.created_at.tzinfo is None
            for record in records
        ):
            errors.append("Backup record timestamps must include a timezone.")
    return errors


def _merge_counts(
    records: list[WorkspaceInvestigation] | list[Case], existing: dict[str, datetime]
) -> tuple[list[WorkspaceInvestigation | Case], tuple[int, int, int]]:
    writes: list[WorkspaceInvestigation | Case] = []
    added = updated = skipped = 0
    for record in records:
        current = existing.get(str(record.id))
        if current is None:
            added += 1
            writes.append(record)
        elif record.updated_at > current:
            updated += 1
            writes.append(record)
        else:
            skipped += 1
    return writes, (added, updated, skipped)


def _restore_postgres(bundle: BackupBundle, url: str) -> RestoreResult:
    """Merge both record families in one PostgreSQL transaction."""
    psycopg = cast(Any, importlib.import_module("psycopg"))
    with postgres_transaction(psycopg, url) as db:
        workspace_existing = {
            str(row[0]): row[1]
            for row in db.execute(
                "SELECT id, updated_at FROM threatlens_workspace_records"
            ).fetchall()
        }
        case_existing = {
            str(row[0]): row[1]
            for row in db.execute("SELECT id, updated_at FROM threatlens_case_records").fetchall()
        }
        workspace_writes, workspace_result = _merge_counts(
            bundle.investigations, workspace_existing
        )
        case_writes, case_result = _merge_counts(bundle.cases, case_existing)
        with db.cursor() as cursor:
            cursor.executemany(
                "INSERT INTO threatlens_workspace_records(id,updated_at,payload) "
                "VALUES (%s,%s,%s::jsonb) ON CONFLICT(id) DO UPDATE SET "
                "updated_at=EXCLUDED.updated_at,payload=EXCLUDED.payload "
                "WHERE threatlens_workspace_records.updated_at<EXCLUDED.updated_at",
                [(item.id, item.updated_at, item.model_dump_json()) for item in workspace_writes],
            )
            cursor.executemany(
                "INSERT INTO threatlens_case_records(id,updated_at,payload) "
                "VALUES (%s,%s,%s::jsonb) ON CONFLICT(id) DO UPDATE SET "
                "updated_at=EXCLUDED.updated_at,payload=EXCLUDED.payload "
                "WHERE threatlens_case_records.updated_at<EXCLUDED.updated_at",
                [(item.id, item.updated_at, item.model_dump_json()) for item in case_writes],
            )
    return RestoreResult(
        investigations_added=workspace_result[0],
        investigations_updated=workspace_result[1],
        investigations_skipped=workspace_result[2],
        cases_added=case_result[0],
        cases_updated=case_result[1],
        cases_skipped=case_result[2],
    )


@router.get("/api/v1/backup")
def export_backup(
    workspace: Annotated[WorkspaceService, Depends(get_workspace_service)],
    cases: Annotated[CaseService, Depends(get_case_service)],
) -> Response:
    started = time.perf_counter()
    with cases.lock(), workspace.lock():
        bundle = BackupBundle(
            exported_at=datetime.now(UTC),
            owner_user_id=owner_user_id(),
            investigations=workspace.snapshot(),
            cases=cases.snapshot(),
        )
    bundle = bundle.model_copy(update={"digest": _digest(bundle)})
    _record("export", True, len(bundle.investigations), len(bundle.cases), started)
    return Response(
        content=bundle.model_dump_json(indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="threatlens-backup.json"'},
    )


@router.post("/api/v1/backup/validate", response_model=RestorePreview)
def validate_backup(
    bundle: BackupBundle,
    workspace: Annotated[WorkspaceService, Depends(get_workspace_service)],
    cases: Annotated[CaseService, Depends(get_case_service)],
) -> RestorePreview:
    started = time.perf_counter()
    errors = _errors(bundle)
    if errors:
        _record("validate", False, len(bundle.investigations), len(bundle.cases), started)
        return RestorePreview(
            valid=False,
            investigations=len(bundle.investigations),
            cases=len(bundle.cases),
            conflicts=0,
            errors=errors,
        )
    _, scans = _merge_counts(
        bundle.investigations, {str(item.id): item.updated_at for item in workspace.snapshot()}
    )
    _, incidents = _merge_counts(
        bundle.cases, {str(item.id): item.updated_at for item in cases.snapshot()}
    )
    preview = RestorePreview(
        valid=not errors,
        investigations=len(bundle.investigations),
        cases=len(bundle.cases),
        conflicts=scans[1] + scans[2] + incidents[1] + incidents[2],
        added=scans[0] + incidents[0],
        updated=scans[1] + incidents[1],
        kept=scans[2] + incidents[2],
        errors=errors,
        warnings=[
            "Legacy backup has no ownership metadata. Confirm it belongs to you before restore."
        ]
        if bundle.schema_version == 1
        else [],
        legacy_confirmation_required=bundle.schema_version == 1,
    )
    _record("validate", preview.valid, preview.investigations, preview.cases, started)
    return preview


@router.post("/api/v1/backup/test", response_model=BackupTestResult)
def test_backup(bundle: BackupBundle) -> BackupTestResult:
    """Verify integrity and an isolated serialize/parse round trip; never write data."""
    started = time.perf_counter()
    errors = _errors(bundle)
    round_trip = False
    if not errors:
        parsed = BackupBundle.model_validate_json(bundle.model_dump_json())
        round_trip = (
            [item.id for item in parsed.investigations]
            == [item.id for item in bundle.investigations]
            and [item.id for item in parsed.cases] == [item.id for item in bundle.cases]
            and _verified(parsed)
        )
        if not round_trip:
            errors.append("Backup round-trip verification failed.")
    result = BackupTestResult(
        valid=not errors,
        digest_verified=_verified(bundle),
        round_trip_verified=round_trip,
        investigations=len(bundle.investigations),
        cases=len(bundle.cases),
        errors=errors,
    )
    _record("test", result.valid, result.investigations, result.cases, started)
    return result


@router.get("/api/v1/backup/history", response_model=BackupHistory)
def backup_history() -> BackupHistory:
    """Return recent process-local backup activity without backup contents."""
    return BackupHistory(entries=list(_history))


@router.post("/api/v1/backup/restore", response_model=RestoreResult)
def restore_backup(
    bundle: BackupBundle,
    workspace: Annotated[WorkspaceService, Depends(get_workspace_service)],
    cases: Annotated[CaseService, Depends(get_case_service)],
    allow_legacy: Annotated[bool, Query()] = False,
) -> RestoreResult:
    started = time.perf_counter()
    errors = _errors(bundle)
    if errors:
        _record("restore", False, len(bundle.investigations), len(bundle.cases), started)
        raise HTTPException(status_code=422, detail=errors)
    if bundle.schema_version == 1 and not allow_legacy:
        raise HTTPException(
            status_code=409, detail="Confirm ownership of this legacy backup before restore"
        )
    database_url = os.getenv("DATABASE_URL", "")
    if os.getenv("THREATLENS_STORAGE_BACKEND", "file").lower() == "postgres" and database_url:
        result = _restore_postgres(bundle, database_url)
    elif os.getenv("THREATLENS_STORAGE_BACKEND", "file").lower() == "sqlite":
        path = Path(os.getenv("THREATLENS_DATABASE_PATH", "data/threatlens.db"))
        with sqlite_transaction(path):
            workspace_result = workspace.merge_snapshot(bundle.investigations)
            case_result = cases.merge_snapshot(bundle.cases)
        result = RestoreResult(
            investigations_added=workspace_result[0],
            investigations_updated=workspace_result[1],
            investigations_skipped=workspace_result[2],
            cases_added=case_result[0],
            cases_updated=case_result[1],
            cases_skipped=case_result[2],
        )
    else:
        try:
            # Fixed order matches case-link operations; nested saves are reentrant.
            with cases.lock(), workspace.lock():
                workspace_result = workspace.merge_snapshot(bundle.investigations)
                case_result = cases.merge_snapshot(bundle.cases)
        except Exception as exc:
            _record("restore", False, len(bundle.investigations), len(bundle.cases), started)
            raise HTTPException(
                status_code=500,
                detail="Local restore was incomplete. Some records may have merged; "
                "inspect Workspace before retrying.",
            ) from exc
        result = RestoreResult(
            investigations_added=workspace_result[0],
            investigations_updated=workspace_result[1],
            investigations_skipped=workspace_result[2],
            cases_added=case_result[0],
            cases_updated=case_result[1],
            cases_skipped=case_result[2],
        )
    _record("restore", True, len(bundle.investigations), len(bundle.cases), started)
    return result
