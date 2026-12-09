"""REST API routes for BandwagonHost (KiwiVM) & SolusVM VPS traffic quota monitoring."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from ..models import (
    VPSMonitorCreateRequest,
    VPSMonitorUpdateRequest,
    VPSRefreshRequest,
    VPSTestRequest,
)
from ..vps_monitor import VPSMonitorError

router = APIRouter(prefix="/api/vps", tags=["vps"])


@router.get("/monitors")
def list_vps_monitors(request: Request) -> dict[str, Any]:
    svc = request.app.state.vps_monitor
    return {"monitors": svc.list_monitors()}


@router.post("/monitors")
async def create_vps_monitor(payload: VPSMonitorCreateRequest, request: Request) -> dict[str, Any]:
    svc = request.app.state.vps_monitor
    try:
        monitor = await svc.create_monitor(payload.model_dump())
    except (ValueError, VPSMonitorError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"monitor": monitor, "monitors": svc.list_monitors()}


@router.put("/monitors/{monitor_id}")
async def update_vps_monitor(
    monitor_id: str,
    payload: VPSMonitorUpdateRequest,
    request: Request,
) -> dict[str, Any]:
    svc = request.app.state.vps_monitor
    try:
        monitor = await svc.update_monitor(monitor_id, payload.model_dump(exclude_unset=True))
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, VPSMonitorError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"monitor": monitor, "monitors": svc.list_monitors()}


@router.delete("/monitors/{monitor_id}")
def delete_vps_monitor(monitor_id: str, request: Request) -> dict[str, Any]:
    svc = request.app.state.vps_monitor
    if not svc.delete_monitor(monitor_id):
        raise HTTPException(status_code=404, detail="VPS 监控项不存在")
    return {"ok": True, "monitors": svc.list_monitors()}


@router.post("/refresh")
async def refresh_vps_monitors(
    request: Request,
    payload: VPSRefreshRequest | None = None,
) -> dict[str, Any]:
    svc = request.app.state.vps_monitor
    mid = payload.monitor_id if payload else None
    if mid is not None and svc.get_monitor_raw(mid) is None:
        raise HTTPException(status_code=404, detail="VPS 监控项不存在")
    monitors = await svc.refresh(monitor_id=mid, force=True)
    return {"monitors": monitors}


@router.post("/test")
async def test_vps_monitor(payload: VPSTestRequest, request: Request) -> dict[str, Any]:
    svc = request.app.state.vps_monitor
    return await svc.test_credentials(payload.model_dump())
