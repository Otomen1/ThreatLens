"""Offline verification of wire attempts, routing and snapshot semantics."""

import asyncio
from unittest.mock import AsyncMock

import httpx
import pytest

from threatlens.api.routes import investigation as api
from threatlens.api.schemas import DetectRequest
from threatlens.investigation.cache import InvestigationCache, cache_key
from threatlens.providers import AggregatedResult, ProviderSummary, ResultStatus
from threatlens.providers.http import HttpClient
from threatlens.search import detect
from threatlens.system import telemetry
from threatlens.system.metrics import MetricsRegistry


@pytest.mark.asyncio
async def test_attempts_are_isolated_and_retries_observable(monkeypatch):
    monkeypatch.setenv("THREATLENS_STORAGE_BACKEND", "memory")
    metrics = MetricsRegistry()
    monkeypatch.setattr(telemetry, "registry", metrics)

    async def scan(name):
        attempts = 0

        def handle(request):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ReadTimeout("private transport message")
            if attempts == 2:
                return httpx.Response(503)
            return httpx.Response(429, headers={"x-ratelimit-remaining": "0", "retry-after": "60"})

        with telemetry.measure_scan() as observed:
            with telemetry.provider_scope(name):
                client = HttpClient(transport=httpx.MockTransport(handle), backoff=0, max_retries=2)
                await client.get("https://example.test/")
            assert observed.attempts == {name: 3}
            assert observed.remaining == {name: 0}
        assert metrics.provider_quota[name]["retry_after"] == "60"

    await asyncio.gather(scan("one"), scan("two"))
    assert len(metrics.provider_events) == 6
    assert sum(e["failure"] == "timeout" for e in metrics.provider_events) == 2
    assert "private" not in str(metrics.provider_events)


def test_fast_uses_configured_source_and_respects_exclusions(monkeypatch):
    for key in (
        "ABUSEIPDB_API_KEY",
        "ABUSE_CH_AUTH_KEY",
        "URLHAUS_AUTH_KEY",
        "MALWAREBAZAAR_AUTH_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OTX_API_KEY", "sample")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "sample")
    service = api._build_service()
    entity = detect("192.0.2.14")
    assert service.routed_provider_names(entity, scan_mode="fast") == ["otx"]
    assert service.routed_provider_names(
        entity, scan_mode="fast", excluded_providers=frozenset({"otx"})
    ) == ["virustotal"]
    assert service.routed_provider_names(entity, scan_mode="standard") == ["otx", "virustotal"]
    assert "abuseipdb" in service.unconfigured(entity, frozenset())


@pytest.mark.asyncio
async def test_hit_and_failed_refresh_preserve_original_usage(monkeypatch):
    monkeypatch.setenv("THREATLENS_STORAGE_BACKEND", "memory")
    monkeypatch.setenv("OTX_API_KEY", "sample")
    monkeypatch.setattr(telemetry, "registry", MetricsRegistry())
    monkeypatch.setattr(api, "_investigation_cache", InvestigationCache())
    svc = api._build_service()
    monkeypatch.setattr(api, "_investigation_service", svc)
    entity = detect("192.0.2.14")
    base = AggregatedResult(entity_type=entity.type, entity_value=entity.value)

    async def run(*args, **kwargs):
        with telemetry.provider_scope("otx"):
            telemetry.observe_response(200 if ok else 503, {})
        status = ResultStatus.NOT_FOUND if ok else ResultStatus.ERROR
        return base.model_copy(
            update={"providers": [ProviderSummary(provider="otx", status=status)]}
        ), base

    mock = AsyncMock(side_effect=run)
    monkeypatch.setattr(svc, "investigate", mock)

    async def check(refresh=False):
        return await api._run_investigation(
            entity, request=DetectRequest(query=entity.value, refresh=refresh), service=svc
        )

    ok = True
    first = await check()
    assert first.new_requests == 1
    ok = False
    failed = await check(True)
    assert failed.cache.status == "bypassed"
    hit = await check()
    assert hit.investigation_id == first.investigation_id
    assert hit.new_requests == 0 and hit.provider_attempts == {"otx": 1}
    assert mock.await_count == 2


def test_urlhaus_credentials_invalidate_cache(monkeypatch):
    def key():
        return cache_key(
            entity_type="domain", value="example.org", scan_mode="standard", providers=["urlhaus"]
        )

    original = key()
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "only-for-test")
    assert key() != original


def test_another_instance_sees_transport_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("THREATLENS_STORAGE_BACKEND", "sqlite")
    monkeypatch.setenv("THREATLENS_DATABASE_PATH", str(tmp_path / "db"))
    reader = MetricsRegistry()
    writer = MetricsRegistry()
    writer.record_provider_http("otx", status_code=0, headers={}, failure="network_error")
    reader.refresh_provider_state()
    assert reader.provider_events[-1]["failure"] == "network_error"


def test_quota_timing_accepts_http_dates_without_echoing_arbitrary_headers(monkeypatch):
    monkeypatch.setenv("THREATLENS_STORAGE_BACKEND", "memory")
    registry = MetricsRegistry()
    date = "Wed, 21 Oct 2015 07:28:00 GMT"
    registry.record_provider_http(
        "test",
        status_code=429,
        headers={"retry-after": date, "ratelimit-reset": "private"},
    )
    assert registry.provider_quota["test"]["retry_after"] == date
    assert registry.provider_quota["test"]["reset_at"] is None
