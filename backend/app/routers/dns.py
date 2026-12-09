"""AdGuard Home DNS management & connection configuration API routes (`/api/dns/*`)."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request

from ..agh_client import AGHNotConfiguredError, AGHUpstreamError
from ..models import (
    AGHConfigSaveRequest,
    AGHConfigTestRequest,
    AGHProtectionRequest,
    AGHRewriteDeleteRequest,
    AGHRewriteItem,
    AGHRewriteUpdateRequest,
)

router = APIRouter(prefix="/api/dns", tags=["dns"])


def _handle_agh_error(exc: Exception) -> HTTPException:
    if isinstance(exc, AGHNotConfiguredError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, ValueError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, AGHUpstreamError):
        return HTTPException(status_code=502, detail=str(exc))
    return HTTPException(status_code=502, detail="AdGuard Home 接口调用异常")


@router.get("/config")
def get_dns_config(request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    return agh.get_sanitized_config()


@router.post("/config/test")
async def test_dns_config(payload: AGHConfigTestRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.test_connection(
            url=payload.url,
            username=payload.username,
            password=payload.password,
            timeout_seconds=payload.timeout_seconds,
            use_saved_password=payload.use_saved_password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/config")
def save_dns_config(payload: AGHConfigSaveRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return agh.save_config(
            url=payload.url,
            username=payload.username,
            password=payload.password,
            timeout_seconds=payload.timeout_seconds,
            preserve_existing_password=True,
            clear_password=payload.clear_password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/config")
def delete_dns_config(request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    return agh.delete_config()


@router.get("/status")
async def get_dns_status(request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    registry = request.app.state.device_registry
    return await agh.get_status(device_registry=registry)


@router.get("/querylog")
async def get_dns_querylog(
    request: Request,
    search: str = Query(default=""),
    response_status: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
    older_than: str = Query(default=""),
    client: str = Query(default=""),
    mode: Literal["fast", "deep"] = Query(default="fast"),
) -> dict[str, Any]:
    agh = request.app.state.agh_client
    registry = request.app.state.device_registry
    try:
        return await agh.get_querylog(
            device_registry=registry,
            search=search,
            response_status=response_status,
            limit=limit,
            older_than=older_than,
            client_filter=client,
            mode=mode,
        )
    except Exception as exc:
        raise _handle_agh_error(exc) from exc


@router.get("/rewrites")
async def list_dns_rewrites(request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.list_rewrites()
    except Exception as exc:
        raise _handle_agh_error(exc) from exc


@router.post("/rewrites")
async def add_dns_rewrite(payload: AGHRewriteItem, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.add_rewrite(payload.domain, payload.answer, enabled=payload.enabled)
    except Exception as exc:
        raise _handle_agh_error(exc) from exc


@router.put("/rewrites")
async def update_dns_rewrite(payload: AGHRewriteUpdateRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.update_rewrite(payload.target.model_dump(), payload.update.model_dump())
    except Exception as exc:
        raise _handle_agh_error(exc) from exc


@router.delete("/rewrites")
async def delete_dns_rewrite(payload: AGHRewriteDeleteRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.delete_rewrite(payload.domain, payload.answer)
    except Exception as exc:
        raise _handle_agh_error(exc) from exc


@router.post("/cache/clear")
async def clear_dns_cache(request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.clear_cache()
    except Exception as exc:
        raise _handle_agh_error(exc) from exc


@router.post("/protection")
async def toggle_dns_protection(payload: AGHProtectionRequest, request: Request) -> dict[str, Any]:
    agh = request.app.state.agh_client
    try:
        return await agh.set_protection(payload.enabled)
    except Exception as exc:
        raise _handle_agh_error(exc) from exc
