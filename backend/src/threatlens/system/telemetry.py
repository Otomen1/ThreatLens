"""Passive provider HTTP telemetry; never performs an extra request."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field

from .metrics import registry

_provider: ContextVar[str | None] = ContextVar("threatlens_provider", default=None)


@dataclass
class ScanUsage:
    attempts: dict[str, int] = field(default_factory=dict)
    remaining: dict[str, int] = field(default_factory=dict)


_scan: ContextVar[ScanUsage | None] = ContextVar("scan_usage", default=None)


@contextmanager
def measure_scan() -> Iterator[ScanUsage]:
    # Child tasks inherit this scan's collector, never another concurrent scan's.
    usage = ScanUsage()
    token = _scan.set(usage)
    try:
        yield usage
    finally:
        _scan.reset(token)


@contextmanager
def provider_scope(name: str) -> Iterator[None]:
    token = enter_provider(name)
    try:
        yield
    finally:
        leave_provider(token)


def enter_provider(name: str) -> Token[str | None]:
    return _provider.set(name)


def leave_provider(token: Token[str | None]) -> None:
    _provider.reset(token)


def observe_response(
    status_code: int, headers: Mapping[str, str], *, failure: str | None = None
) -> None:
    provider = _provider.get()
    if provider:
        scan = _scan.get()
        if scan is not None:
            scan.attempts[provider] = scan.attempts.get(provider, 0) + 1
            for name in ("x-ratelimit-remaining", "ratelimit-remaining", "x-rate-limit-remaining"):
                value = headers.get(name, "").strip()
                if value.isascii() and value.isdecimal() and len(value) <= 15:
                    scan.remaining[provider] = int(value)
                    break
        registry.record_provider_http(
            provider, status_code=status_code, headers=dict(headers), failure=failure
        )
