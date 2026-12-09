"""Traffic analytics, leak audit, VPS quota forecast, device aliases/UniFi sync, conn-agent health & live enrichment API."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request

from ..models import DeviceAliasRequest, EnrichConnectionsRequest

router = APIRouter(prefix="/api/traffic", tags=["traffic"])


@router.get("/summary")
def get_traffic_summary(
    request: Request,
    range: Literal["24h", "7d", "30d"] = Query(default="24h"),
    scope: Literal["all", "proxy", "direct", "metered"] = Query(default="all"),
    tier: str = Query(default=""),
    tag: str = Query(default=""),
    outbound: str = Query(default=""),
    client_key: str = Query(default=""),
    scene: str = Query(default=""),
) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    vps_monitor = request.app.state.vps_monitor
    return collector.query_summary(
        vps_monitor,
        range_key=range,
        scope=scope,
        tier=tier.strip(),
        tag=tag.strip(),
        outbound=outbound.strip(),
        client_key=client_key.strip(),
        scene=scene.strip(),
    )


@router.get("/leaks")
def get_traffic_leaks(
    request: Request,
    range: Literal["24h", "7d"] = Query(default="24h"),
) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    ruleset_index = request.app.state.ruleset_index
    vps_monitor = request.app.state.vps_monitor
    return collector.query_leaks(ruleset_index, vps_monitor, range_key=range)


@router.get("/quota-forecast")
def get_quota_forecast(request: Request) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    vps_monitor = request.app.state.vps_monitor
    return collector.query_quota_forecast(vps_monitor)


@router.get("/devices")
def list_devices(request: Request) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    registry = request.app.state.device_registry
    observed = collector.db.get_observed_ips()
    return registry.list_devices(observed_ips=observed)


@router.put("/devices/{ip}")
def set_device_alias(ip: str, payload: DeviceAliasRequest, request: Request) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    registry = request.app.state.device_registry
    try:
        resolved = registry.set_alias(ip, payload.alias, payload.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "device": resolved,
        **registry.list_devices(observed_ips=collector.db.get_observed_ips()),
    }


@router.delete("/devices/{ip}")
def delete_device_alias(ip: str, request: Request) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    registry = request.app.state.device_registry
    deleted = registry.delete_alias(ip)
    if not deleted:
        raise HTTPException(status_code=404, detail="该 IP 未设置手动别名")
    return {
        "ok": True,
        **registry.list_devices(observed_ips=collector.db.get_observed_ips()),
    }


@router.post("/devices/sync-unifi")
async def sync_unifi_devices(request: Request) -> dict[str, Any]:
    registry = request.app.state.device_registry
    return await registry.sync_unifi(force=True)


@router.get("/agents")
async def get_conn_agents_health(request: Request) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    agents = await collector.get_agents_health()
    return {
        "agents": agents,
        "collector": collector.get_collector_status(),
    }


@router.post("/enrich-connections")
async def enrich_connections(payload: EnrichConnectionsRequest, request: Request) -> dict[str, Any]:
    collector = request.app.state.traffic_collector
    items = [c.model_dump() for c in payload.connections]
    results = await collector.enrich_live_connections(items)
    return {"results": results}
