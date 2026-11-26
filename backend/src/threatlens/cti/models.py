"""Bounded CTI contracts. Currency is stored as integer millionths of a dollar."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(UTC)


class Category(StrEnum):
    VULNERABILITIES = "vulnerabilities"
    BREACHES = "breaches"
    RANSOMWARE = "ransomware"


class Verification(StrEnum):
    UNVERIFIED = "unverified"
    REPORTED = "reported"
    CORROBORATED = "corroborated"
    CONFIRMED = "officially_confirmed"


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool = False
    interval_hours: int = 24
    daily_limit: int = Field(default=60, ge=3, le=60)
    monthly_limit: int = Field(default=1860, ge=3, le=1860)
    brief_limit: int = Field(default=20, ge=1, le=20)
    malaysia_only: bool = False
    keywords: tuple[str, ...] = ()

    @field_validator("interval_hours")
    @classmethod
    def interval(cls, value: int) -> int:
        if value not in (6, 12, 24):
            raise ValueError("Choose a 6, 12 or 24 hour interval")
        return value

    @field_validator("keywords")
    @classmethod
    def bounded_keywords(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) > 30 or any(not v.strip() or len(v) > 80 for v in values):
            raise ValueError("Use at most 30 keywords of 1–80 characters")
        return tuple(dict.fromkeys(v.strip().lower() for v in values))


class Source(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_]{1,15}$")
    category: Category
    enabled: bool = False
    validated_at: datetime | None = None
    removed: bool = False
    identity_url: str | None = None
    activity_url: str | None = None
    note: str = Field(
        default="Candidate; identity and recent activity require validation", max_length=500
    )
    last_success_at: datetime | None = None
    last_outcome: str | None = None

    @field_validator("validated_at", "last_success_at")
    @classmethod
    def aware_validation_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("Source validation requires a timezone-aware timestamp")
        return value


class Billing(BaseModel):
    plan: str = "unknown"
    allowance_micros: int = Field(default=0, ge=0)
    used_micros: int = Field(default=0, ge=0)
    cycle_start: datetime | None = None
    cycle_end: datetime | None = None
    checked_at: datetime | None = None
    error_code: str | None = None


class MonitorState(BaseModel):
    settings: Settings = Field(default_factory=Settings)
    billing: Billing = Field(default_factory=Billing)
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    next_due_at: datetime | None = None
    last_manual_at: datetime | None = None
    last_credit_check_at: datetime | None = None
    pause_reason: str | None = None


class CollectionRun(BaseModel):
    id: str
    batch_id: str
    category: Category
    usernames: tuple[str, ...]
    since: datetime
    until: datetime
    cycle_start: datetime
    reserved_micros: int = 25_000
    requested: int = Field(ge=1, le=20)
    status: str = "reserved"
    provider_run_id: str | None = None
    dataset_id: str | None = None
    provider_build: str | None = None
    started_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    reported_micros: int | None = None
    dataset_offset: int = 0
    collected: int = 0
    inserted: int = 0
    filtered: int = 0
    duplicates: int = 0
    observed_usernames: tuple[str, ...] = ()
    partial: bool = False
    error_code: str | None = None


class Evidence(BaseModel):
    url: str = Field(max_length=2000)
    note: str = Field(min_length=1, max_length=500)


class Post(BaseModel):
    id: str
    external_post_id: str = Field(pattern=r"^\d{1,30}$")
    username: str = Field(pattern=r"^[A-Za-z0-9_]{1,15}$")
    display_name: str = Field(max_length=150)
    text: str = Field(max_length=6000)
    url: str
    published_at: datetime
    collected_at: datetime = Field(default_factory=utcnow)
    category: Category
    secondary_categories: tuple[Category, ...] = ()
    cves: tuple[str, ...] = ()
    malaysia_related: bool = False
    regional_evidence: str | None = None
    priority: str = "medium"
    confidence: str = "low"
    verification: Verification = Verification.REPORTED
    priority_reason: str = "Source-reported intelligence"
    relevance_score: int = 0
    content_hash: str
    evidence: tuple[Evidence, ...] = ()
    reviewed_at: datetime | None = None
    reviewed_by: str | None = None
    is_read: bool = False
    is_bookmarked: bool = False


class PostPage(BaseModel):
    items: list[Post]
    total: int
    page: int
    page_size: int


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verification: Verification
    priority: str = Field(pattern=r"^(critical|high|medium|low)$")
    evidence: tuple[Evidence, ...] = Field(max_length=6)
    reason: str = Field(min_length=1, max_length=500)


class UserStateUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    is_read: bool | None = None
    is_bookmarked: bool | None = None


class ApifyUsage(BaseModel):
    configured: bool
    enabled: bool
    status: str
    plan: str
    allowance_usd: float | None
    account_used_usd: float | None
    threatlens_used_usd: float
    reserved_usd: float
    safety_reserve_usd: float = 0.25
    remaining_usd: float | None
    available_usd: float | None
    used_percent: float | None
    cycle_start: datetime | None
    cycle_end: datetime | None
    checked_at: datetime | None
    last_success_at: datetime | None
    next_due_at: datetime | None
    error_code: str | None
