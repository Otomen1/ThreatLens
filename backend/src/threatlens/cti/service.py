"""Cloud orchestration. All launch decisions share durable limits and reservations."""

from __future__ import annotations

import logging
import os
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from threading import Lock
from uuid import uuid4
from zoneinfo import ZoneInfo

from .models import ApifyUsage, Billing, Category, CollectionRun, utcnow
from .normalize import normalize, safe_url
from .provider import ApifyProvider, ProviderError, micros
from .storage import CtiStorage

logger = logging.getLogger(__name__)
SAFETY_MICROS = 250_000
ACTIVE = {"reserved", "launching", "running", "ingesting", "unknown"}
_MALAYSIA = ZoneInfo("Asia/Kuala_Lumpur")


def master_enabled() -> bool:
    return os.getenv("CTI_MONITORING_ENABLED", "false").lower() == "true"


def next_slot(now: datetime, hours: int) -> datetime:
    anchor = now.astimezone(_MALAYSIA).replace(hour=7, minute=0, second=0, microsecond=0)
    if anchor > now:
        anchor -= timedelta(days=1)
    slots = int((now - anchor).total_seconds() // (hours * 3600)) + 1
    return (anchor + timedelta(hours=slots * hours)).astimezone(UTC)


def reserved(run: CollectionRun, billing: Billing, now: datetime) -> int:
    if run.status == "cancelled" and run.provider_run_id is None and run.reported_micros == 0:
        return 0
    if run.status in ACTIVE or run.reported_micros is None:
        return run.reserved_micros
    # Reporting may lag completion. Keep a conservative hold until a later fresh snapshot.
    reconciled_after = (run.completed_at or now) + timedelta(minutes=15)
    if billing.checked_at is None or billing.checked_at < reconciled_after:
        return run.reserved_micros
    return 0


class CtiService:
    def __init__(self, storage: CtiStorage, provider: ApifyProvider | None = None) -> None:
        self.storage = storage
        self.provider = provider or ApifyProvider()

    def maintain(self) -> None:
        """Release only provably unstarted work; ambiguous launches retain their funds."""
        now = utcnow()
        with self.storage.transaction() as tx:
            for run in tx.runs():
                if now - run.started_at < timedelta(minutes=10):
                    continue
                if run.status == "reserved":
                    run.status = "cancelled"
                    run.reported_micros = 0
                    run.completed_at = now
                    run.error_code = "interrupted_before_start"
                    tx.save_run(run)
                elif run.status == "launching" and not run.provider_run_id:
                    run.status = "unknown"
                    run.error_code = "launch_outcome_unknown"
                    tx.save_run(run)
            tx.cleanup()

    def usage(self) -> ApifyUsage:
        now = utcnow()
        with self.storage.transaction() as tx:
            state, runs = tx.state(), tx.runs()
        billing = state.billing
        pending = sum(reserved(run, billing, now) for run in runs)
        used = sum(
            run.reported_micros or 0 for run in runs if run.cycle_start == billing.cycle_start
        )
        valid = billing.checked_at is not None and billing.error_code is None
        remaining = max(0, billing.allowance_micros - billing.used_micros)
        available = max(0, remaining - pending - SAFETY_MICROS)
        status = state.pause_reason or "ready"
        if not master_enabled() or not state.settings.enabled:
            status = "disabled"
        elif not self.provider.token:
            status = "not_configured"
        elif not valid:
            status = "usage_unavailable"
        elif available == 0:
            status = "budget_paused"
        elif any(run.status in ACTIVE for run in runs):
            status = "collecting"
        return ApifyUsage(
            configured=bool(self.provider.token),
            enabled=master_enabled() and state.settings.enabled,
            status=status,
            plan=billing.plan,
            allowance_usd=billing.allowance_micros / 1e6 if valid else None,
            account_used_usd=billing.used_micros / 1e6 if valid else None,
            threatlens_used_usd=used / 1e6,
            reserved_usd=pending / 1e6,
            remaining_usd=remaining / 1e6 if valid else None,
            available_usd=available / 1e6 if valid else None,
            used_percent=min(100, billing.used_micros / billing.allowance_micros * 100)
            if valid and billing.allowance_micros
            else None,
            cycle_start=billing.cycle_start,
            cycle_end=billing.cycle_end,
            checked_at=billing.checked_at,
            last_success_at=state.last_success_at,
            next_due_at=state.next_due_at,
            error_code=billing.error_code,
        )

    async def check_credit(self, *, manual: bool = False) -> Billing:
        now = utcnow()
        if manual:
            with self.storage.transaction() as tx:
                state = tx.state()
                if state.last_credit_check_at and now - state.last_credit_check_at < timedelta(
                    minutes=5
                ):
                    raise ProviderError("credit_check_cooldown")
                state.last_credit_check_at = now
                tx.save_state(state)
        try:
            billing = await self.provider.billing()
        except ProviderError as exc:
            with self.storage.transaction() as tx:
                state = tx.state()
                state.billing.error_code = exc.code
                state.pause_reason = "usage_unavailable"
                tx.save_state(state)
            raise
        with self.storage.transaction() as tx:
            state = tx.state()
            state.billing = billing
            state.pause_reason = None
            tx.save_state(state)
        return billing

    async def collect(self, *, manual: bool = False, pilot: bool = False) -> dict[str, object]:
        now = utcnow()
        self.maintain()
        if not master_enabled():
            return {"status": "disabled", "runs": []}
        with self.storage.transaction() as tx:
            state = tx.state()
            if not state.settings.enabled and not pilot:
                return {"status": "disabled", "runs": []}
            if not manual and not pilot and state.next_due_at and now < state.next_due_at:
                return {"status": "not_due", "runs": []}
            if (
                manual
                and state.last_manual_at
                and now - state.last_manual_at < timedelta(minutes=30)
            ):
                return {"status": "cooldown", "runs": []}
            if any(run.status in ACTIVE for run in tx.runs()):
                return {"status": "busy", "runs": []}
        callback = os.getenv("CTI_WEBHOOK_URL", "")
        secret = os.getenv("CTI_WEBHOOK_SECRET", "")
        safe_url(callback)
        if not secret:
            raise ProviderError("webhook_not_configured")
        await self.check_credit()
        batch = uuid4().hex
        intents: list[CollectionRun] = []
        with self.storage.transaction() as tx:
            state, runs = tx.state(), tx.runs()
            if any(run.status in ACTIVE for run in runs):
                return {"status": "busy", "runs": []}
            if (not state.settings.enabled and not pilot) or not master_enabled():
                return {"status": "disabled", "runs": []}
            if not manual and not pilot and state.next_due_at and now < state.next_due_at:
                return {"status": "not_due", "runs": []}
            if (
                manual
                and state.last_manual_at
                and now - state.last_manual_at < timedelta(minutes=30)
            ):
                return {"status": "cooldown", "runs": []}
            billing = state.billing
            if billing.error_code or billing.cycle_start is None:
                raise ProviderError("usage_unavailable")
            day = now.astimezone(_MALAYSIA).date()
            daily = sum(
                run.requested for run in runs if run.started_at.astimezone(_MALAYSIA).date() == day
            )
            monthly = sum(
                run.requested
                for run in runs
                if (
                    run.started_at.astimezone(_MALAYSIA).year,
                    run.started_at.astimezone(_MALAYSIA).month,
                )
                == (now.astimezone(_MALAYSIA).year, now.astimezone(_MALAYSIA).month)
            )
            allowance = min(
                state.settings.daily_limit - daily, state.settings.monthly_limit - monthly
            )
            available = billing.allowance_micros - billing.used_micros - SAFETY_MICROS
            available -= sum(reserved(run, billing, now) for run in runs)
            sources = [
                s
                for s in tx.sources()
                if s.enabled
                and not s.removed
                and s.validated_at
                and now - max(s.validated_at, s.last_success_at or s.validated_at)
                < timedelta(days=30)
            ]
            for category in Category:
                names = tuple(s.username for s in sources if s.category == category)
                interval_divisor = 24 // state.settings.interval_hours
                limit = min(5 if pilot else max(1, 20 // interval_divisor), allowance)
                charge = 33_333 if pilot else 25_000
                if not names or limit <= 0 or available < charge:
                    continue
                previous = [
                    run
                    for run in runs
                    if run.category == category and run.status == "completed" and not run.partial
                ]
                since = max(
                    now - timedelta(hours=72),
                    max((run.until for run in previous), default=now - timedelta(hours=24))
                    - timedelta(minutes=30),
                )
                rotation = len([r for r in runs if r.category == category]) % len(names)
                names = names[rotation:] + names[:rotation]
                run = CollectionRun(
                    id=uuid4().hex,
                    batch_id=batch,
                    category=category,
                    usernames=names,
                    since=since,
                    until=now,
                    cycle_start=billing.cycle_start,
                    requested=limit,
                    reserved_micros=charge,
                )
                tx.save_run(run)
                intents.append(run)
                available -= charge
                allowance -= limit
            state.last_attempt_at = now
            if manual:
                state.last_manual_at = now
            state.next_due_at = next_slot(now, state.settings.interval_hours)
            state.pause_reason = (
                None
                if intents
                else (
                    "sources_unavailable"
                    if not sources
                    else "budget_paused"
                    if available < 25_000
                    else "result_limit_reached"
                )
            )
            tx.save_state(state)
        halted = False
        for run in intents:
            reason = "prior_launch_unknown" if halted else await self._launch_permission(pilot)
            if reason:
                run.status = "cancelled"
                run.reported_micros = 0
                run.completed_at = utcnow()
                run.error_code = reason
                halted = True
                with self.storage.transaction() as tx:
                    tx.save_run(run)
                    state = tx.state()
                    state.pause_reason = reason
                    tx.save_state(state)
                continue
            try:
                with self.storage.transaction() as tx:
                    current = next((r for r in tx.runs() if r.id == run.id), None)
                    if current is None or current.status != "reserved":
                        continue
                    run.status = "launching"
                    tx.save_run(run)
                data = await self.provider.start(run, callback, secret)
                run.provider_run_id = str(data["id"])
                run.status = "running"
                run.provider_build = str(data.get("buildId", "")) or None
                dataset = data.get("defaultDatasetId")
                run.dataset_id = dataset if isinstance(dataset, str) else None
            except ProviderError as exc:
                # A response can be lost after the remote run starts. Never retry this POST.
                run.status = "unknown"
                run.error_code = exc.code
                halted = True
                logger.warning("CTI start outcome unknown run=%s code=%s", run.id, exc.code)
            with self.storage.transaction() as tx:
                current = next((r for r in tx.runs() if r.id == run.id), None)
                if current and current.status == "launching":
                    tx.save_run(run)
        return {"status": "started" if intents else "paused", "runs": [run.id for run in intents]}

    async def _launch_permission(self, pilot: bool) -> str | None:
        try:
            await self.check_credit()
        except ProviderError:
            return "usage_unavailable"
        with self.storage.transaction() as tx:
            state = tx.state()
            if not master_enabled() or (not state.settings.enabled and not pilot):
                return "disabled"
            total_reserved = sum(reserved(run, state.billing, utcnow()) for run in tx.runs())
            if (
                state.billing.used_micros + total_reserved + SAFETY_MICROS
                > state.billing.allowance_micros
            ):
                return "budget_paused"
        return None

    async def resolve_unknown(self, local_id: str, provider_run_id: str) -> None:
        with self.storage.transaction() as tx:
            run = next((r for r in tx.runs() if r.id == local_id), None)
            if run is not None and run.provider_run_id == provider_run_id:
                return
            if run is None or run.status not in ACTIVE or run.status == "reserved":
                raise ProviderError("run_mismatch")
            if run.provider_run_id is not None:
                raise ProviderError("run_mismatch")
        await self.provider.validate_input(provider_run_id, run)
        with self.storage.transaction() as tx:
            current = next((r for r in tx.runs() if r.id == local_id), None)
            if current is None or current.status not in ACTIVE:
                return
            if current.provider_run_id not in (None, provider_run_id):
                raise ProviderError("run_mismatch")
            current.provider_run_id = provider_run_id
            current.status = "running"
            tx.save_run(current)

    async def reconcile(self, provider_run_id: str | None = None) -> dict[str, object]:
        self.maintain()
        with self.storage.transaction() as tx:
            runs = [run for run in tx.runs() if run.status in ACTIVE and run.provider_run_id]
        if provider_run_id:
            runs = [run for run in runs if run.provider_run_id == provider_run_id]
        processed = 0
        pending = 0
        for run in runs[:12]:
            try:
                await self._ingest(run)
                processed += 1
            except ProviderError as exc:
                pending += 1
                logger.warning("CTI reconciliation pending run=%s code=%s", run.id, exc.code)
                with self.storage.transaction() as tx:
                    current = next((r for r in tx.runs() if r.id == run.id), None)
                    if current and current.status in ACTIVE:
                        current.error_code = exc.code
                        tx.save_run(current)
        return {
            "status": "partial" if pending else "checked",
            "runs_checked": processed,
            "pending": pending,
        }

    async def _ingest(self, run: CollectionRun) -> None:
        assert run.provider_run_id
        data = await self.provider.run(run.provider_run_id)
        if data.get("id") != run.provider_run_id:
            raise ProviderError("invalid_response")
        if data.get("status") in {"READY", "RUNNING", "ABORTING", "TIMING-OUT"}:
            return
        if data.get("status") not in {"SUCCEEDED", "FAILED", "TIMED-OUT", "ABORTED"}:
            raise ProviderError("invalid_response")
        run.provider_build = str(data.get("buildId", "")) or run.provider_build
        cost = data.get("usageTotalUsd")
        run.reported_micros = micros(cost) if cost is not None else None
        dataset = data.get("defaultDatasetId")
        if not isinstance(dataset, str):
            if data.get("status") == "SUCCEEDED":
                raise ProviderError("invalid_response")
            run.status, run.partial = "failed", True
            run.completed_at, run.error_code = utcnow(), "actor_failed"
            with self.storage.transaction() as tx:
                tx.save_run(run)
            return
        run.dataset_id = dataset
        with self.storage.transaction() as tx:
            sources = [s for s in tx.sources() if s.username in run.usernames]
            settings = tx.state().settings
        now = utcnow()
        # At most four bounded pages, including diagnostics. Excess output remains partial.
        for _ in range(4):
            rows = await self.provider.dataset(dataset, run.dataset_offset)
            with self.storage.transaction() as tx:
                current = next((item for item in tx.runs() if item.id == run.id), None)
                if current is None or current.status not in ACTIVE:
                    return
                if current.dataset_offset != run.dataset_offset:
                    return
                for row in rows:
                    run.collected += 1
                    post = normalize(row, sources, now)
                    if post is not None and run.since <= post.published_at < run.until:
                        run.observed_usernames = tuple(
                            sorted({*run.observed_usernames, post.username.lower()})
                        )
                    if (
                        post is None
                        or not run.since <= post.published_at < run.until
                        or (settings.malaysia_only and not post.malaysia_related)
                        or (
                            settings.keywords
                            and not any(k in post.text.lower() for k in settings.keywords)
                        )
                        or run.collected > run.requested
                    ):
                        run.filtered += 1
                        continue
                    if tx.save_post(post):
                        run.inserted += 1
                    else:
                        run.duplicates += 1
                run.dataset_offset += len(rows)
                run.status = "ingesting"
                tx.save_run(run)
            if len(rows) < 20:
                break
        run.partial = (
            data.get("status") != "SUCCEEDED" or run.collected >= run.requested or len(rows) == 20
        )
        run.status = "completed" if data.get("status") == "SUCCEEDED" else "failed"
        run.completed_at = now
        run.error_code = None if run.status == "completed" else "actor_failed"
        with self.storage.transaction() as tx:
            tx.save_run(run)
            state = tx.state()
            if run.status == "completed":
                state.last_success_at = now
            tx.save_state(state)
            for source in sources:
                observed = source.username.lower() in run.observed_usernames
                source.last_outcome = (
                    "partial" if run.partial else "posts_observed" if observed else "not_reported"
                )
                if run.status == "completed" and observed:
                    source.last_success_at = now
                tx.save_source(source)
            tx.cleanup()
        with suppress(ProviderError):
            await self.check_credit()
            await self.abort_if_exhausted()

    async def abort_if_exhausted(self) -> None:
        with self.storage.transaction() as tx:
            state = tx.state()
            active = [run for run in tx.runs() if run.provider_run_id and run.status in ACTIVE]
        if (
            not state.billing.error_code
            and state.billing.used_micros >= state.billing.allowance_micros - SAFETY_MICROS
        ):
            for run in active:
                assert run.provider_run_id
                await self.provider.abort(run.provider_run_id)


_service: CtiService | None = None
_lock = Lock()


def get_service() -> CtiService:
    global _service
    if _service is None:
        with _lock:
            if _service is None:
                from ..api.auth import owner_user_id

                owner = owner_user_id()
                if owner is None:
                    raise RuntimeError("Owner configuration is required")
                _service = CtiService(CtiStorage(owner))
    return _service


def usage_snapshot() -> ApifyUsage | None:
    """Dashboard reads are passive and must not depend on the collector's availability."""
    if not os.getenv("APIFY_API_TOKEN") and not master_enabled():
        return None
    try:
        return get_service().usage()
    except Exception as exc:
        logger.warning("CTI snapshot unavailable [%s]", type(exc).__name__)
        return None
