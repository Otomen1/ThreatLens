"""Fixed-host, bounded Apify REST adapter. Calls never log tokens or raw payloads."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from decimal import ROUND_CEILING, Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from .models import Billing, CollectionRun, utcnow


class _PrivateApifyLog(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Apify's documented run API accepts ad-hoc webhook definitions in the query.
        # httpx logs request URLs at INFO; discard that query before any handler sees it.
        if isinstance(record.args, tuple):
            values: list[object] = []
            for value in record.args:
                if isinstance(value, (str, httpx.URL)) and str(value).startswith(
                    "https://api.apify.com/"
                ):
                    parts = urlsplit(str(value))
                    value = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
                values.append(value)
            record.args = tuple(values)
        return True


_request_log = logging.getLogger("httpx")
if not any(isinstance(item, _PrivateApifyLog) for item in _request_log.filters):
    _request_log.addFilter(_PrivateApifyLog())


class ProviderError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def micros(value: object) -> int:
    try:
        number = Decimal(str(value))
        if not number.is_finite() or not 0 <= number <= 1_000_000:
            raise ValueError("Invalid currency")
        return int((number * 1_000_000).to_integral_value(rounding=ROUND_CEILING))
    except (InvalidOperation, ValueError, TypeError, OverflowError) as exc:
        raise ProviderError("invalid_usage") from exc


def provider_date(value: object) -> datetime:
    try:
        date = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if date.tzinfo is None:
            raise ValueError("Missing timezone")
        return date
    except ValueError as exc:
        raise ProviderError("invalid_response") from exc


class ApifyProvider:
    def __init__(self, token: str | None = None, transport: httpx.AsyncBaseTransport | None = None):
        self.token = token if token is not None else os.getenv("APIFY_API_TOKEN", "")
        self.transport = transport

    async def request(
        self,
        method: str,
        path: str,
        *,
        body: object = None,
        params: dict[str, str | int | float | bool | None] | None = None,
    ) -> Any:
        if not self.token:
            raise ProviderError("not_configured")
        try:
            async with (
                httpx.AsyncClient(
                    base_url="https://api.apify.com/v2",
                    timeout=httpx.Timeout(15, connect=5),
                    follow_redirects=False,
                    transport=self.transport,
                    headers={"Authorization": f"Bearer {self.token}"},
                ) as client,
                client.stream(method, path, json=body, params=params) as response,
            ):
                if response.status_code in (401, 403):
                    raise ProviderError("unauthorized")
                if response.status_code == 429:
                    raise ProviderError("rate_limited")
                if not 200 <= response.status_code < 300:
                    raise ProviderError("upstream_error")
                payload = bytearray()
                async for chunk in response.aiter_bytes():
                    payload.extend(chunk)
                    if len(payload) > 1_000_000:
                        raise ProviderError("payload_limit")
                return json.loads(payload)
        except httpx.TimeoutException as exc:
            raise ProviderError("timeout") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise ProviderError("invalid_response") from exc

    async def billing(self) -> Billing:
        # Sequential calls avoid bursty account requests and fail closed on any missing field.
        try:
            user = (await self.request("GET", "/users/me"))["data"]
            usage = (await self.request("GET", "/users/me/usage/monthly"))["data"]
            limits = (await self.request("GET", "/users/me/limits"))["data"]
            plan = user["plan"]
            tier = str(plan["tier"]).upper()
            if tier != "FREE" or micros(plan["monthlyBasePriceUsd"]) != 0:
                raise ProviderError("free_plan_required")
            cycle = usage["usageCycle"]
            start, end = provider_date(cycle["startAt"]), provider_date(cycle["endAt"])
            other = limits["monthlyUsageCycle"]
            if start != provider_date(other["startAt"]) or end != provider_date(other["endAt"]):
                raise ProviderError("cycle_mismatch")
            now = utcnow()
            if not start <= now < end:
                raise ProviderError("cycle_mismatch")
            allowance = min(
                5_000_000,
                micros(plan["monthlyUsageCreditsUsd"]),
                micros(limits["limits"]["maxMonthlyUsageUsd"]),
            )
            return Billing(
                plan=tier,
                allowance_micros=allowance,
                used_micros=micros(usage["totalUsageCreditsUsdAfterVolumeDiscount"]),
                cycle_start=start,
                cycle_end=end,
                checked_at=now,
            )
        except (KeyError, TypeError, AttributeError) as exc:
            raise ProviderError("invalid_usage") from exc

    async def start(
        self, run: CollectionRun, webhook_url: str, webhook_secret: str
    ) -> dict[str, Any]:
        payload = {
            "twitterHandles": list(run.usernames),
            "maxItems": run.requested,
            "maxItemsPerTarget": 7,
            "queryType": "Latest",
            "since_time": run.since.isoformat(),
            "until_time": run.until.isoformat(),
            "tweetTypes": {"excludeRetweets": True, "excludeReplies": True},
        }
        hooks = [
            {
                "eventTypes": [
                    "ACTOR.RUN.SUCCEEDED",
                    "ACTOR.RUN.FAILED",
                    "ACTOR.RUN.TIMED_OUT",
                    "ACTOR.RUN.ABORTED",
                ],
                "requestUrl": webhook_url,
                "headersTemplate": json.dumps({"Authorization": f"Bearer {webhook_secret}"}),
                "payloadTemplate": '{"collection_id":"' + run.id + '","resource":{{resource}}}',
            }
        ]
        raw = await self.request(
            "POST",
            "/acts/xquik~x-tweet-scraper/runs",
            body=payload,
            params={
                "timeout": 180,
                "maxTotalChargeUsd": str(Decimal(run.reserved_micros) / 1_000_000),
                "webhooks": json.dumps(hooks),
            },
        )
        data = raw.get("data") if isinstance(raw, dict) else None
        if not isinstance(data, dict) or not isinstance(data.get("id"), str):
            raise ProviderError("invalid_response")
        return data

    async def run(self, run_id: str) -> dict[str, Any]:
        raw = await self.request("GET", f"/actor-runs/{_identifier(run_id)}")
        if not isinstance(raw, dict) or not isinstance(raw.get("data"), dict):
            raise ProviderError("invalid_response")
        return dict(raw["data"])

    async def validate_input(self, run_id: str, expected: CollectionRun) -> None:
        """Resolve ambiguous launches by matching upstream Actor identity and exact input."""
        data = await self.run(run_id)
        actor = await self.request("GET", "/acts/xquik~x-tweet-scraper")
        metadata = actor.get("data") if isinstance(actor, dict) else None
        if not isinstance(metadata, dict) or data.get("actId") != metadata.get("id"):
            raise ProviderError("run_mismatch")
        store = _identifier(str(data.get("defaultKeyValueStoreId", "")))
        payload = await self.request("GET", f"/key-value-stores/{store}/records/INPUT")
        if not isinstance(payload, dict):
            raise ProviderError("run_mismatch")
        if (
            payload.get("twitterHandles") != list(expected.usernames)
            or payload.get("maxItems") != expected.requested
            or payload.get("since_time") != expected.since.isoformat()
            or payload.get("until_time") != expected.until.isoformat()
        ):
            raise ProviderError("run_mismatch")

    async def dataset(self, dataset_id: str, offset: int) -> list[object]:
        raw = await self.request(
            "GET",
            f"/datasets/{_identifier(dataset_id)}/items",
            params={"offset": offset, "limit": 20, "format": "json"},
        )
        if not isinstance(raw, list) or len(raw) > 20:
            raise ProviderError("invalid_response")
        return raw

    async def abort(self, run_id: str) -> None:
        await self.request("POST", f"/actor-runs/{_identifier(run_id)}/abort")


def _identifier(value: str) -> str:
    if not value.isalnum() or len(value) > 80:
        raise ProviderError("invalid_response")
    return value
