"""Ruleset catalog search, geosite content preview, and Surge .list verification routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/rulesets", tags=["rulesets"])


class VerifySurgeRequest(BaseModel):
    surge_list: str = Field(..., min_length=1)
    domain: str | None = None


@router.get("/status")
def get_rulesets_status(request: Request) -> dict[str, Any]:
    return request.app.state.ruleset_index.get_status()


@router.post("/refresh")
async def refresh_rulesets(request: Request) -> dict[str, Any]:
    idx = request.app.state.ruleset_index
    return await idx.refresh_all(force=True)


@router.get("/search")
def search_rulesets(
    request: Request,
    q: str = Query(default="", description="Category keyword or domain/URL"),
    limit: int = Query(default=25, ge=1, le=100),
) -> dict[str, Any]:
    idx = request.app.state.ruleset_index
    policy = request.app.state.store.read_draft_policy()
    return idx.search(q, limit=limit, policy=policy)


@router.get("/geosite/{category}")
def preview_geosite(
    category: str,
    request: Request,
    q: str = Query(default="", description="Optional substring filter"),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    idx = request.app.state.ruleset_index
    if not idx.is_geosite_ready:
        raise HTTPException(status_code=503, detail="geosite.dat 尚未加载，请先刷新规则库索引")
    policy = request.app.state.store.read_draft_policy()
    res = idx.preview_category(category, q=q, limit=limit, policy=policy)
    if res is None:
        raise HTTPException(status_code=404, detail=f"geosite.dat 中未找到分类: {category}")
    return res


@router.post("/verify-surge")
async def verify_surge_list(payload: VerifySurgeRequest, request: Request) -> dict[str, Any]:
    idx = request.app.state.ruleset_index
    try:
        return await idx.verify_surge_list(payload.surge_list, domain=payload.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
