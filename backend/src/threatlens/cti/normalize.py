"""Deterministic reporting labels, with no automatic incident confirmation."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from .models import Category, Post, Source

TERMS = {
    Category.VULNERABILITIES: (
        "vulnerability",
        "vulnerabilities",
        "cve-",
        "zero-day",
        "zero day",
        "security patch",
        "remote code execution",
    ),
    Category.BREACHES: (
        "data breach",
        "data leak",
        "credential leak",
        "stolen data",
        "database leak",
        "data exposure",
        "initial access broker",
        "dark web",
    ),
    Category.RANSOMWARE: (
        "ransomware",
        "double extortion",
        "ransom note",
        "encryptor",
        "ransomware-as-a-service",
        "victim disclosure",
    ),
}
_PROMOTION = re.compile(
    r"\b(webinar|hiring|recruitment|register now|sponsored|discount code)\b", re.I
)
_SECRETS = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{12,}\."
    r"|\b(?:password|api[_ -]?key|access[_ -]?token)\s*[:=]\s*\S+"
    r"|[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}:[^\s]+",
    re.I,
)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_REGION = re.compile(r"\bMalaysia(?:n)?\b|\b[\w.-]+\.(?:gov|com)\.my\b", re.I)


def safe_url(value: str, *, x_only: bool = False) -> str:
    if len(value) > 2000:
        raise ValueError("Link is too long")
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        valid = (
            parsed.scheme == "https"
            and bool(host)
            and not parsed.username
            and not parsed.password
            and parsed.port in (None, 443)
        )
    except ValueError as exc:
        raise ValueError("Invalid link") from exc
    if not valid or host in {"localhost", "localhost.localdomain"} or host.endswith(".onion"):
        raise ValueError("Use a public HTTPS source link")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError("Use a public HTTPS source link")
    if x_only and host not in {"x.com", "www.x.com", "twitter.com", "www.twitter.com"}:
        raise ValueError("Use an original X post link")
    return value


def _date(raw: object) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        try:
            value = parsedate_to_datetime(raw)
        except (ValueError, TypeError, OverflowError):
            return None
    return value if value.tzinfo is not None else None


def normalize(row: object, sources: list[Source], now: datetime) -> Post | None:
    if not isinstance(row, dict):
        return None
    key = row.get("id")
    text = row.get("text") or row.get("fullText")
    author = row.get("author")
    if not isinstance(key, str) or not re.fullmatch(r"\d{1,30}", key):
        return None
    if not isinstance(text, str) or not isinstance(author, dict) or _SECRETS.search(text):
        return None
    if row.get("isReply") or row.get("isRetweet") or row.get("resultType", "tweet") != "tweet":
        return None
    username = author.get("userName") or author.get("username")
    if not isinstance(username, str):
        return None
    source = next((s for s in sources if s.username.lower() == username.lower()), None)
    if source is None:
        return None
    date = _date(row.get("createdAt"))
    if date is None or date > now + timedelta(minutes=5):
        return None
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text).strip()[:6000]
    if len(text) < 25 or _PROMOTION.search(text):
        return None
    lower = text.lower()
    labels = [category for category, terms in TERMS.items() if any(t in lower for t in terms)]
    if not labels:
        return None
    primary = source.category if source.category in labels else labels[0]
    match = _REGION.search(text)
    cves = tuple(sorted({value.upper() for value in _CVE.findall(text)}))[:30]
    priority = "medium"
    reason = "Relevant source report; independent confirmation has not been established"
    if (
        primary == Category.VULNERABILITIES
        and cves
        and any(
            word in lower
            for word in (
                "actively exploited",
                "exploitation in the wild",
                "remote code execution",
                "authentication bypass",
            )
        )
    ):
        priority = "high"
        reason = "The source explicitly reports exploitation or a serious vulnerability"
    digest = hashlib.sha256(re.sub(r"\s+", " ", lower).encode()).hexdigest()
    name = author.get("name")
    return Post(
        id=f"x:{key}",
        external_post_id=key,
        username=source.username,
        display_name=name[:150] if isinstance(name, str) else source.username,
        text=text,
        url=f"https://x.com/{source.username}/status/{key}",
        published_at=date,
        collected_at=now,
        category=primary,
        secondary_categories=tuple(category for category in labels if category != primary),
        cves=cves,
        malaysia_related=bool(match),
        regional_evidence=match.group(0) if match else None,
        priority=priority,
        confidence="medium" if len(labels) > 1 or cves else "low",
        priority_reason=reason,
        relevance_score=10 * len(labels) + 5 * bool(cves) + 5 * bool(match),
        content_hash=digest,
    )
