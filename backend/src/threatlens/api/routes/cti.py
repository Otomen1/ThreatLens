"""Owner APIs and exact-path machine credentials for private CTI monitoring."""

from __future__ import annotations

import asyncio
import hmac
import os
from datetime import timedelta
from typing import Annotated, Any
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from pydantic import ValidationError

from ...cti.models import (
    Category,
    Post,
    PostPage,
    Review,
    Settings,
    Source,
    UserStateUpdate,
    Verification,
    utcnow,
)
from ...cti.normalize import safe_url
from ...cti.provider import ProviderError
from ...cti.service import CtiService, get_service, master_enabled
from ..auth import VerifiedIdentity, owner_user_id, require_owner_identity

router = APIRouter(prefix="/api/v1/cti", tags=["private-cti"])
MACHINE_PATHS = {
    "/api/v1/cti/internal/tick": "CTI_CRON_SECRET",
    "/api/v1/cti/internal/completion": "CTI_WEBHOOK_SECRET",
}


def machine_identity(path: str, authorization: str, method: str) -> VerifiedIdentity | None:
    name = MACHINE_PATHS.get(path)
    secret = os.getenv(name, "") if name else ""
    owner = owner_user_id()
    if (
        method == "POST"
        and secret
        and owner
        and hmac.compare_digest(authorization, f"Bearer {secret}")
    ):
        return VerifiedIdentity(owner, float("inf"), f"cti:{name}")
    return None


def owner(request: Request, response: Response) -> None:
    response.headers["Cache-Control"] = "private, no-store"
    identity = require_owner_identity(request)
    if identity.credential.startswith("cti:"):
        raise HTTPException(403, "This credential cannot access owner operations")


def service() -> CtiService:
    try:
        return get_service()
    except RuntimeError as exc:
        raise HTTPException(503, "CTI storage or owner configuration is unavailable") from exc


Service = Annotated[CtiService, Depends(service)]


async def operation(call: Any) -> Any:
    try:
        return await call
    except ProviderError as exc:
        status = 429 if exc.code == "credit_check_cooldown" else 503
        raise HTTPException(
            status,
            {"error_code": exc.code, "message": "Collection is paused; check CTI settings"},
            headers={"Retry-After": "300"} if status == 429 else None,
        ) from exc
    except ValueError as exc:
        raise HTTPException(422, "Check the collector's callback configuration") from exc


@router.get("/home", dependencies=[Depends(owner)])
def home(svc: Service) -> dict[str, object]:
    now = utcnow()
    since = (now - timedelta(hours=24)).timestamp()
    with svc.storage.transaction() as tx:
        settings = tx.state().settings
        groups = {
            category.value: tx.page(category=category, since=since, page_size=20)
            for category in Category
        }
        allocation = {
            Category.VULNERABILITIES.value: 8,
            Category.BREACHES.value: 6,
            Category.RANSOMWARE.value: 6,
        }
        selected: list[Post] = []
        overflow: list[Post] = []
        for category, page in groups.items():
            ranked = sorted(
                page.items,
                key=lambda p: (
                    {"critical": 4, "high": 3, "medium": 2, "low": 1}[p.priority],
                    p.relevance_score,
                    p.published_at,
                ),
                reverse=True,
            )
            selected.extend(ranked[: allocation[category]])
            overflow.extend(ranked[allocation[category] :])
        selected.extend(
            sorted(overflow, key=lambda p: (p.relevance_score, p.published_at), reverse=True)[
                : max(0, settings.brief_limit - len(selected))
            ]
        )
        brief = sorted(selected, key=lambda p: p.published_at, reverse=True)[: settings.brief_limit]
        cves = sorted({cve for group in groups.values() for p in group.items for cve in p.cves})
        counts = {key: group.total for key, group in groups.items()}
    return {
        "brief": brief,
        "counts": counts,
        "cves_in_brief_candidates": cves,
        "usage": svc.usage(),
        "generated_at": now,
    }


@router.get("/posts", response_model=PostPage, dependencies=[Depends(owner)])
def posts(
    svc: Service,
    page: int = Query(1, ge=1, le=10000),
    page_size: int = Query(20, ge=1, le=50),
    category: Category | None = None,
    priority: str = Query("", pattern=r"^(|critical|high|medium|low)$"),
    verification: Verification | None = None,
    source: str = Query("", max_length=15, pattern=r"^[A-Za-z0-9_]*$"),
    query: str = Query("", max_length=200),
    malaysia: bool = False,
    unread: bool = False,
    bookmarked: bool = False,
    hours: int = Query(2160, ge=1, le=2160),
) -> PostPage:
    with svc.storage.transaction() as tx:
        return tx.page(
            page=page,
            page_size=page_size,
            category=category,
            priority=priority,
            verification=verification.value if verification else "",
            source=source,
            query=query,
            malaysia=malaysia,
            unread=unread,
            bookmarked=bookmarked,
            since=0 if bookmarked else (utcnow() - timedelta(hours=hours)).timestamp(),
        )


@router.get("/posts/{post_id}", dependencies=[Depends(owner)])
def detail(post_id: str, svc: Service) -> dict[str, object]:
    with svc.storage.transaction() as tx:
        post = tx.post(post_id)
        if post is None:
            raise HTTPException(404, "Post not found")
        # Exact CVE links provide vulnerability context, not incident corroboration.
        return {
            "post": post,
            "related": [
                {
                    "reason": "References the same CVE",
                    "cve": cve,
                    "href": f"/threat-feed?tab=vulnerabilities&query={cve}",
                }
                for cve in post.cves
            ],
        }


@router.patch("/posts/{post_id}/state", response_model=Post, dependencies=[Depends(owner)])
def post_state(post_id: str, body: UserStateUpdate, svc: Service) -> Post:
    with svc.storage.transaction() as tx:
        post = tx.post(post_id)
        if post is None:
            raise HTTPException(404, "Post not found")
        if body.is_read is not None:
            post.is_read = body.is_read
        if body.is_bookmarked is not None:
            if (
                body.is_bookmarked
                and not post.is_bookmarked
                and tx.page(bookmarked=True).total >= 500
            ):
                raise HTTPException(409, "The 500-bookmark limit has been reached")
            post.is_bookmarked = body.is_bookmarked
        tx.save_post(post, update=True)
        return post


@router.post("/posts/{post_id}/review", response_model=Post, dependencies=[Depends(owner)])
def review(post_id: str, body: Review, request: Request, svc: Service) -> Post:
    if (
        body.verification in {Verification.CORROBORATED, Verification.CONFIRMED}
        and not body.evidence
    ):
        raise HTTPException(422, "Provide evidence for elevated verification")
    if body.priority == "critical" and (
        body.verification != Verification.CONFIRMED or not body.evidence
    ):
        raise HTTPException(422, "Critical priority requires official confirmation and evidence")
    try:
        for evidence in body.evidence:
            safe_url(evidence.url)
    except ValueError as exc:
        raise HTTPException(422, "Use public HTTPS evidence links") from exc
    with svc.storage.transaction() as tx:
        post = tx.post(post_id)
        if post is None:
            raise HTTPException(404, "Post not found")
        before = post.model_dump()
        post.verification, post.priority = body.verification, body.priority
        post.evidence, post.priority_reason = body.evidence, body.reason
        post.reviewed_at = utcnow()
        post.reviewed_by = require_owner_identity(request).user_id
        tx.review(
            uuid4().hex,
            post.id,
            {"before": before, "after": post.model_dump()},
        )
        tx.save_post(post, update=True)
        return post


@router.get("/sources", response_model=list[Source], dependencies=[Depends(owner)])
def sources(svc: Service) -> list[Source]:
    with svc.storage.transaction() as tx:
        return [source for source in tx.sources() if not source.removed]


@router.put("/sources/{username}", response_model=Source, dependencies=[Depends(owner)])
def save_source(username: str, body: Source, svc: Service) -> Source:
    if username.lower() != body.username.lower():
        raise HTTPException(422, "Source username does not match")
    if body.enabled:
        try:
            if not body.validated_at or not (
                utcnow() - timedelta(days=30) <= body.validated_at <= utcnow()
            ):
                raise ValueError("Validate recent activity first")
            safe_url(body.identity_url or "")
            safe_url(body.activity_url or "", x_only=True)
        except ValueError as exc:
            raise HTTPException(
                422, "Record identity and recent-post evidence before enabling"
            ) from exc
    with svc.storage.transaction() as tx:
        records = tx.sources()
        if not any(s.username.lower() == username.lower() for s in records) and len(records) >= 50:
            raise HTTPException(409, "The source registry is limited to 50 accounts")
        tx.save_source(body)
    return body


@router.delete("/sources/{username}", dependencies=[Depends(owner)])
def remove_source(username: str, svc: Service) -> dict[str, bool]:
    with svc.storage.transaction() as tx:
        source = next((s for s in tx.sources() if s.username.lower() == username.lower()), None)
        if source is None:
            raise HTTPException(404, "Source not found")
        source.enabled, source.removed = False, True
        tx.save_source(source)
    return {"removed": True}


@router.get("/settings", dependencies=[Depends(owner)])
def settings(svc: Service) -> dict[str, object]:
    with svc.storage.transaction() as tx:
        return {
            "settings": tx.state().settings,
            "configured": bool(svc.provider.token),
            "deployment_enabled": master_enabled(),
            "timezone": "Asia/Kuala_Lumpur",
        }


@router.patch("/settings", response_model=Settings, dependencies=[Depends(owner)])
def save_settings(svc: Service, body: Annotated[dict[str, object], Body()]) -> Settings:
    try:
        with svc.storage.transaction() as tx:
            state = tx.state()
            state.settings = Settings.model_validate({**state.settings.model_dump(), **body})
            state.next_due_at = None
            tx.save_state(state)
            return state.settings
    except ValidationError as exc:
        raise HTTPException(422, "Invalid monitoring settings") from exc


@router.get("/runs", dependencies=[Depends(owner)])
def runs(svc: Service, limit: int = Query(30, ge=1, le=100)) -> list[dict[str, object]]:
    with svc.storage.transaction() as tx:
        cutoff = utcnow() - timedelta(days=30)
        return [run.model_dump(mode="json") for run in tx.runs() if run.started_at >= cutoff][
            :limit
        ]


@router.post("/refresh", dependencies=[Depends(owner)], status_code=202)
async def refresh(svc: Service) -> Any:
    return await operation(svc.collect(manual=True))


@router.post("/pilot", dependencies=[Depends(owner)], status_code=202)
async def pilot(svc: Service) -> Any:
    return await operation(svc.collect(manual=True, pilot=True))


@router.post("/usage/check", dependencies=[Depends(owner)])
async def credit(svc: Service) -> Any:
    await operation(svc.check_credit(manual=True))
    await operation(svc.abort_if_exhausted())
    return svc.usage()


@router.post("/internal/tick")
async def tick(request: Request, response: Response, svc: Service) -> Any:
    response.headers["Cache-Control"] = "private, no-store"
    identity = require_owner_identity(request)
    if identity.credential != "cti:CTI_CRON_SECRET":
        raise HTTPException(403, "Scheduler credential required")
    async with asyncio.timeout(240):
        await svc.reconcile()
        return await operation(svc.collect())


@router.post("/internal/completion")
async def completion(
    request: Request, response: Response, svc: Service, body: Annotated[dict[str, object], Body()]
) -> Any:
    response.headers["Cache-Control"] = "private, no-store"
    identity = require_owner_identity(request)
    if identity.credential != "cti:CTI_WEBHOOK_SECRET":
        raise HTTPException(403, "Completion credential required")
    resource = body.get("resource")
    run_id = resource.get("id") if isinstance(resource, dict) else None
    if not isinstance(run_id, str) or not run_id.isalnum() or len(run_id) > 80:
        raise HTTPException(422, "Invalid run identity")
    local_id = body.get("collection_id")
    if isinstance(local_id, str):
        await operation(svc.resolve_unknown(local_id, run_id))
    return await operation(svc.reconcile(run_id))


@router.post("/runs/{run_id}/reconcile", dependencies=[Depends(owner)])
async def resolve_run(run_id: str, svc: Service, body: Annotated[dict[str, str], Body()]) -> Any:
    provider_id = body.get("provider_run_id", "")
    await operation(svc.resolve_unknown(run_id, provider_id))
    return await operation(svc.reconcile(provider_id))
