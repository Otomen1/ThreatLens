"""CTI regressions exercise real entry points and durable storage without live credits."""

import asyncio
import importlib
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from threatlens.cti.models import Billing, Category, CollectionRun, Source, Verification, utcnow
from threatlens.cti.normalize import normalize, safe_url
from threatlens.cti.provider import ApifyProvider, ProviderError, micros
from threatlens.cti.service import CtiService, next_slot
from threatlens.cti.storage import CtiStorage

OWNER = "00000000-0000-0000-0000-000000000001"


def row(key="12345678901234567890", username="CISACyber", text=None):
    return {
        "id": key,
        "author": {"userName": username, "name": "Fixture reporter"},
        "text": text or "CVE-2026-1234 vulnerability is actively exploited. Patch is available.",
        "createdAt": (utcnow() - timedelta(minutes=5)).isoformat(),
    }


class FakeProvider(ApifyProvider):
    def __init__(self):
        super().__init__("fixture-token")
        now = utcnow()
        self.snapshot = Billing(
            plan="FREE",
            allowance_micros=5_000_000,
            used_micros=0,
            cycle_start=now - timedelta(days=1),
            cycle_end=now + timedelta(days=29),
            checked_at=now,
        )
        self.started = []
        self.failed = False
        self.unknown = False
        self.payload = [row()]
        self.abort = AsyncMock()

    async def billing(self):
        await asyncio.sleep(0)
        return self.snapshot.model_copy(update={"checked_at": utcnow()})

    async def start(self, run, callback, secret):
        self.started.append(run)
        if self.unknown:
            raise ProviderError("timeout")
        return {
            "id": f"run{len(self.started)}",
            "defaultDatasetId": "dataset1",
            "buildId": "build1",
        }

    async def run(self, run_id):
        return {
            "id": run_id,
            "status": "FAILED" if self.failed else "SUCCEEDED",
            "defaultDatasetId": "dataset1",
            "usageTotalUsd": 0.001,
            "buildId": "build1",
        }

    async def dataset(self, dataset_id, offset):
        return self.payload[offset : offset + 20]


@pytest.fixture(params=["memory", "sqlite"])
def monitor(request, monkeypatch, tmp_path):
    monkeypatch.setenv("THREATLENS_STORAGE_BACKEND", request.param)
    monkeypatch.setenv("THREATLENS_DATABASE_PATH", str(tmp_path / "cti.sqlite"))
    monkeypatch.setenv("CTI_MONITORING_ENABLED", "true")
    monkeypatch.setenv("CTI_WEBHOOK_URL", "https://example.test/api/v1/cti/internal/completion")
    monkeypatch.setenv("CTI_WEBHOOK_SECRET", "fixture-callback-key")
    storage = CtiStorage(OWNER)
    provider = FakeProvider()
    with storage.transaction() as tx:
        state = tx.state()
        state.settings.enabled = True
        tx.save_state(state)
        for category, username in zip(
            Category, ("CISACyber", "DailyDarkWeb", "TMRansomMon"), strict=True
        ):
            tx.save_source(
                Source(
                    username=username,
                    category=category,
                    enabled=True,
                    validated_at=utcnow(),
                    identity_url="https://example.test/about",
                    activity_url=f"https://x.com/{username}/status/123",
                )
            )
    return CtiService(storage, provider)


@pytest.mark.asyncio
async def test_concurrent_launch_reserves_once(monitor):
    results = await asyncio.gather(*(monitor.collect(manual=True) for _ in range(4)))
    assert sum(r["status"] == "started" for r in results) == 1
    assert len(monitor.provider.started) == 3
    assert monitor.usage().reserved_usd == 0.075
    with monitor.storage.transaction() as tx:
        assert sum(r.requested for r in tx.runs()) == 60


@pytest.mark.asyncio
async def test_account_wide_credit_blocks_manual_and_schedule(monitor):
    monitor.provider.snapshot.used_micros = 4_750_000
    for manual in (True, False):
        result = await monitor.collect(manual=manual)
        assert result["status"] in {"paused", "not_due", "cooldown"}
    assert not monitor.provider.started
    assert monitor.usage().status == "budget_paused"


@pytest.mark.asyncio
async def test_missing_usage_fails_closed(monitor):
    monitor.provider.billing = AsyncMock(side_effect=ProviderError("invalid_usage"))
    with pytest.raises(ProviderError):
        await monitor.collect(manual=True)
    assert not monitor.provider.started
    assert monitor.usage().status == "usage_unavailable"


@pytest.mark.asyncio
async def test_unknown_start_keeps_reservation_and_never_retries(monitor):
    monitor.provider.unknown = True
    await monitor.collect(manual=True)
    assert monitor.usage().reserved_usd == 0.025
    assert (await monitor.collect(manual=True))["status"] in {"busy", "cooldown"}
    assert len(monitor.provider.started) == 1


@pytest.mark.asyncio
async def test_ingestion_idempotent_preserves_review_state(monitor):
    await monitor.collect(manual=True)
    await asyncio.gather(monitor.reconcile(), monitor.reconcile())
    with monitor.storage.transaction() as tx:
        assert tx.page().total == 1
        post = tx.page().items[0]
        assert post.external_post_id == "12345678901234567890"
        assert post.verification == Verification.REPORTED
        assert post.cves == ("CVE-2026-1234",)
        post.is_bookmarked = True
        tx.save_post(post, update=True)
    await monitor.reconcile()
    with monitor.storage.transaction() as tx:
        assert tx.page(bookmarked=True).total == 1


def test_transaction_rollback(monitor):
    with pytest.raises(RuntimeError), monitor.storage.transaction() as tx:
        state = tx.state()
        state.settings.enabled = False
        tx.save_state(state)
        raise RuntimeError("rollback")
    with monitor.storage.transaction() as tx:
        assert tx.state().settings.enabled


def test_concurrent_storage_updates_have_no_lost_writes(monitor):
    def increment(_):
        with monitor.storage.transaction() as tx:
            state = tx.state()
            state.settings.brief_limit += 1
            tx.save_state(state)

    with monitor.storage.transaction() as tx:
        state = tx.state()
        state.settings.brief_limit = 1
        tx.save_state(state)
    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(increment, range(8)))
    with monitor.storage.transaction() as tx:
        assert tx.state().settings.brief_limit == 9


@pytest.mark.parametrize(
    "change",
    [
        {"id": "diag:123"},
        {"id": 123},
        {"createdAt": "bad date"},
        {"isReply": True},
        {"isRetweet": True},
        {"resultType": "diagnostic"},
        {"author": {"userName": "unwatched"}},
        {"text": "Join our webinar about ransomware. Register now."},
        {"text": "Data breach password: exposed-value"},
        {"text": "Data leak dump victim@example.test:secret-value"},
    ],
)
def test_invalid_or_sensitive_rows_are_rejected(change):
    data = {**row(), **change}
    assert (
        normalize(data, [Source(username="CISACyber", category=Category.VULNERABILITIES)], utcnow())
        is None
    )


def test_unverified_ransomware_claim_does_not_become_critical():
    post = normalize(
        row(username="TMRansomMon", text="Ransomware group claims a new victim in Malaysia."),
        [Source(username="TMRansomMon", category=Category.RANSOMWARE)],
        utcnow(),
    )
    assert post.priority == "medium" and post.verification == Verification.REPORTED
    assert post.malaysia_related and post.regional_evidence == "Malaysia"


@pytest.mark.parametrize(
    "value",
    [
        "javascript:alert(1)",
        "https://user:pass@example.test/",
        "http://x.com/a",
        "https://localhost/a",
    ],
)
def test_unsafe_evidence_links(value):
    with pytest.raises(ValueError):
        safe_url(value)


def test_schedule_uses_malaysia_seven_am():
    now = datetime(2026, 11, 26, 22, 59, tzinfo=UTC)
    assert next_slot(now, 24) == datetime(2026, 11, 26, 23, tzinfo=UTC)
    assert next_slot(datetime(2026, 11, 26, 23, tzinfo=UTC), 6).hour == 5


def test_money_never_rounds_down_or_accepts_nonfinite():
    assert micros("0.00015") == 150
    assert micros(Decimal("0.0000001")) == 1
    for value in ("NaN", "Infinity", "-1", "1e1000000", None):
        with pytest.raises(ProviderError):
            micros(value)


@pytest.mark.asyncio
async def test_provider_fixed_host_no_redirect_and_safe_errors():
    seen = []

    def handle(request):
        seen.append(request)
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/private"})

    provider = ApifyProvider("fixture-secret", httpx.MockTransport(handle))
    with pytest.raises(ProviderError, match="upstream_error"):
        await provider.request("GET", "/users/me")
    assert len(seen) == 1 and seen[0].url.host == "api.apify.com"
    assert "fixture-secret" not in str(seen[0].url)


@pytest.fixture
def client(monitor, monkeypatch):
    app_module = importlib.import_module("threatlens.api.app")
    route_module = importlib.import_module("threatlens.api.routes.cti")
    monkeypatch.setenv("THREATLENS_OWNER_USER_ID", OWNER)
    monkeypatch.setattr(app_module, "_API_KEY", "fixture-owner-key")
    monkeypatch.setattr(app_module, "supabase_auth_config", lambda: None)
    app_module.app.dependency_overrides[route_module.service] = lambda: monitor
    yield TestClient(app_module.app)
    app_module.app.dependency_overrides.pop(route_module.service, None)


def test_private_routes_and_machine_separation(client, monkeypatch):
    for path in ("/posts", "/settings", "/sources", "/home", "/runs"):
        assert client.get(f"/api/v1/cti{path}").status_code == 401
        assert (
            client.get(f"/api/v1/cti{path}", headers={"x-api-key": "fixture-owner-key"}).status_code
            == 200
        )
    monkeypatch.setenv("CTI_CRON_SECRET", "fixture-cron")
    assert client.post("/api/v1/cti/internal/tick").status_code == 401
    assert (
        client.get(
            "/api/v1/cti/posts", headers={"Authorization": "Bearer fixture-cron"}
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/cti/internal/tick", headers={"x-api-key": "fixture-owner-key"}
        ).status_code
        == 401
    )


def test_settings_validation_and_source_evidence(client):
    headers = {"x-api-key": "fixture-owner-key"}
    assert (
        client.patch(
            "/api/v1/cti/settings", headers=headers, json={"daily_limit": 100000}
        ).status_code
        == 422
    )
    assert (
        client.patch("/api/v1/cti/settings", headers=headers, json={"interval_hours": 12}).json()[
            "interval_hours"
        ]
        == 12
    )
    assert (
        client.put(
            "/api/v1/cti/sources/test",
            headers=headers,
            json={"username": "test", "category": "breaches", "enabled": True},
        ).status_code
        == 422
    )


@pytest.mark.asyncio
async def test_review_requires_evidence_and_persists_owner(client, monitor):
    await monitor.collect(manual=True)
    await monitor.reconcile()
    headers = {"x-api-key": "fixture-owner-key"}
    path = "/api/v1/cti/posts/x:12345678901234567890/review"
    body = {
        "verification": "officially_confirmed",
        "priority": "critical",
        "evidence": [],
        "reason": "Reviewed",
    }
    assert client.post(path, headers=headers, json=body).status_code == 422
    body["evidence"] = [{"url": "https://example.test/advisory", "note": "Fixture evidence"}]
    response = client.post(path, headers=headers, json=body)
    assert response.status_code == 200 and response.json()["reviewed_by"] == OWNER


def billing_payloads():
    now = utcnow()
    cycle = {
        "startAt": (now - timedelta(days=1)).isoformat(),
        "endAt": (now + timedelta(days=29)).isoformat(),
    }
    return {
        "/v2/users/me": {
            "data": {
                "plan": {"tier": "FREE", "monthlyBasePriceUsd": 0, "monthlyUsageCreditsUsd": 5}
            }
        },
        "/v2/users/me/usage/monthly": {
            "data": {"usageCycle": cycle, "totalUsageCreditsUsdAfterVolumeDiscount": 1.25}
        },
        "/v2/users/me/limits": {
            "data": {"monthlyUsageCycle": dict(cycle), "limits": {"maxMonthlyUsageUsd": 4}}
        },
    }


@pytest.mark.asyncio
async def test_real_billing_contract_uses_smaller_account_limit():
    payloads = billing_payloads()
    provider = ApifyProvider(
        "fixture",
        httpx.MockTransport(lambda request: httpx.Response(200, json=payloads[request.url.path])),
    )
    result = await provider.billing()
    assert result.plan == "FREE" and result.allowance_micros == 4_000_000
    assert result.used_micros == 1_250_000 and result.checked_at


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault,code",
    [
        ("paid", "free_plan_required"),
        ("cycle", "cycle_mismatch"),
        ("missing", "invalid_usage"),
        ("negative", "invalid_usage"),
    ],
)
async def test_billing_rejects_unsafe_snapshots(fault, code):
    payloads = billing_payloads()
    if fault == "paid":
        payloads["/v2/users/me"]["data"]["plan"]["tier"] = "STARTER"
    elif fault == "cycle":
        payloads["/v2/users/me/limits"]["data"]["monthlyUsageCycle"]["endAt"] = utcnow().isoformat()
    elif fault == "missing":
        del payloads["/v2/users/me/usage/monthly"]["data"][
            "totalUsageCreditsUsdAfterVolumeDiscount"
        ]
    else:
        payloads["/v2/users/me/limits"]["data"]["limits"]["maxMonthlyUsageUsd"] = -1
    provider = ApifyProvider(
        "fixture",
        httpx.MockTransport(lambda request: httpx.Response(200, json=payloads[request.url.path])),
    )
    with pytest.raises(ProviderError, match=code):
        await provider.billing()


@pytest.mark.asyncio
async def test_http_logging_does_not_expose_callback_secret(caplog):
    caplog.set_level(logging.INFO, logger="httpx")
    provider = ApifyProvider(
        "fixture",
        httpx.MockTransport(lambda request: httpx.Response(200, json={"data": {"id": "run1"}})),
    )
    now = utcnow()
    run = CollectionRun(
        id="local1",
        batch_id="batch1",
        category=Category.BREACHES,
        usernames=("DailyDarkWeb",),
        since=now - timedelta(days=1),
        until=now,
        cycle_start=now,
        requested=5,
    )
    await provider.start(run, "https://example.test/callback", "secret-callback-fixture")
    assert "HTTP Request" in caplog.text
    assert "secret-callback-fixture" not in caplog.text and "webhooks=" not in caplog.text


def test_interrupted_start_releases_only_unattempted_reservations(monitor):
    now = utcnow()
    with monitor.storage.transaction() as tx:
        state = tx.state()
        state.billing = monitor.provider.snapshot
        tx.save_state(state)
        for status in ("reserved", "launching"):
            tx.save_run(
                CollectionRun(
                    id=status,
                    batch_id="batch",
                    category=Category.BREACHES,
                    usernames=("DailyDarkWeb",),
                    since=now - timedelta(days=1),
                    until=now,
                    cycle_start=state.billing.cycle_start,
                    requested=5,
                    status=status,
                    started_at=now - timedelta(minutes=11),
                )
            )
    monitor.maintain()
    with monitor.storage.transaction() as tx:
        rows = {run.id: run for run in tx.runs()}
    assert rows["reserved"].status == "cancelled"
    assert rows["launching"].status == "unknown"
    assert monitor.usage().reserved_usd == 0.025


@pytest.mark.asyncio
async def test_completed_callback_is_idempotent(monitor):
    await monitor.collect(manual=True)
    await monitor.reconcile()
    with monitor.storage.transaction() as tx:
        run = tx.runs()[0]
    await monitor.resolve_unknown(run.id, run.provider_run_id)
    await monitor.reconcile(run.provider_run_id)
    with monitor.storage.transaction() as tx:
        assert tx.page().total == 1


@pytest.mark.asyncio
async def test_unobserved_sources_do_not_report_success(monitor):
    monitor.provider.payload = []
    await monitor.collect(manual=True)
    await monitor.reconcile()
    with monitor.storage.transaction() as tx:
        sources = [source for source in tx.sources() if source.enabled]
    assert all(source.last_success_at is None for source in sources)
    assert all(source.last_outcome == "not_reported" for source in sources)


@pytest.mark.asyncio
async def test_failed_actor_without_dataset_records_terminal_outcome(monitor):
    await monitor.collect(manual=True)

    async def failed(key):
        return {"id": key, "status": "FAILED", "usageTotalUsd": 0.001}

    monitor.provider.run = failed
    await monitor.reconcile()
    with monitor.storage.transaction() as tx:
        assert all(run.status == "failed" for run in tx.runs())
        assert all(run.reported_micros == 1000 for run in tx.runs())


def test_exact_cve_search_and_expiry_keep_bookmarks(monitor):
    with monitor.storage.transaction() as tx:
        source = [Source(username="CISACyber", category=Category.VULNERABILITIES)]
        for key, cve in (("111", "CVE-2026-1234"), ("222", "CVE-2026-12345")):
            post = normalize(
                row(key=key, text=f"New vulnerability {cve} has a patch available."),
                source,
                utcnow(),
            )
            tx.save_post(post)
        assert tx.page(query="cve-2026-1234").total == 1
        assert tx.page(query="%_").total == 0
        posts = tx.page().items
        for index, post in enumerate(posts):
            post.published_at = utcnow() - timedelta(days=91)
            post.is_bookmarked = index == 0
            # Initial inserts set the indexed publication time, so replace fixtures directly.
            if tx.db is None:
                tx.storage.memory["posts"][post.id] = post.model_dump_json()
            else:
                tx.execute(
                    "UPDATE cti_posts SET published_epoch=?,bookmarked=?,payload=? WHERE id=?",
                    (
                        post.published_at.timestamp(),
                        int(post.is_bookmarked),
                        post.model_dump_json(),
                        post.id,
                    ),
                )
            tx.review(f"review{index}", post.id, {"reviewed": True})
        tx.cleanup()
        assert tx.page().total == 1 and tx.page(bookmarked=True).total == 1


@pytest.mark.asyncio
async def test_credit_reservation_release_waits_for_reporting_delay(monitor):
    await monitor.collect(manual=True)
    await monitor.reconcile()
    assert monitor.usage().reserved_usd == 0.075
    with monitor.storage.transaction() as tx:
        for run in tx.runs():
            run.completed_at = utcnow() - timedelta(minutes=16)
            tx.save_run(run)
    await monitor.check_credit()
    assert monitor.usage().reserved_usd == 0


def test_missing_cti_migration_returns_private_setup_error(client, monitor, monkeypatch):
    from threatlens.cti.storage import CtiMigrationRequired

    def missing():
        raise CtiMigrationRequired("Internal schema details")

    monkeypatch.setattr(monitor.storage, "prepare", missing)
    response = client.get("/api/v1/cti/settings", headers={"x-api-key": "fixture-owner-key"})
    assert response.status_code == 503
    assert response.json() == {"detail": {"error_code": "cti_migration_required"}}
    assert response.headers["cache-control"] == "private, no-store"


def test_owner_read_is_passive_and_private(client, monitor):
    monitor.provider.billing = AsyncMock(side_effect=AssertionError("Read must not call Apify"))
    for headers in ({}, {"x-api-key": "fixture-owner-key"}):
        result = client.get("/api/v1/cti/home", headers=headers)
        assert result.headers["cache-control"] == "private, no-store"
        assert result.status_code == (200 if headers else 401)
    monitor.provider.billing.assert_not_awaited()
