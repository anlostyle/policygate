"""Optional IPTV multicast playlist endpoints (disabled unless IPTV_MSD & IPTV_SOURCE_URL are set)."""
from __future__ import annotations

import hmac
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request, Response

router = APIRouter(tags=["iptv"])

M3U_MEDIA_TYPE = "audio/x-mpegurl; charset=utf-8"


def _ensure_iptv_enabled(request: Request):
    iptv = request.app.state.iptv
    if not iptv.is_enabled:
        raise HTTPException(status_code=404, detail="IPTV 模块未启用")
    return iptv


async def _serve_m3u(request: Request, refresh: bool = False) -> Response:
    iptv = _ensure_iptv_enabled(request)
    try:
        content, meta = await iptv.get_playlist(force_refresh=refresh)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"IPTV 上游拉取失败且无本地缓存: {exc}") from exc
    return Response(
        content=content,
        media_type=M3U_MEDIA_TYPE,
        headers={
            "Cache-Control": "no-store",
            "X-IPTV-Cache": str(meta.get("cache", "")),
            "X-IPTV-Channels": str(meta.get("channel_count", 0)),
        },
    )


def _match_playlist_name(request: Request, filename: str) -> None:
    expected_name = request.app.state.settings.iptv_playlist_name
    if filename != expected_name and filename != "playlist.m3u":
        raise HTTPException(status_code=404, detail="IPTV 播放列表不存在")


@router.get("/iptv/{filename}")
async def get_iptv_m3u(
    filename: str,
    request: Request,
    refresh: int = Query(default=0, description="Set to 1 to force upstream refresh"),
) -> Response:
    _ensure_iptv_enabled(request)
    _match_playlist_name(request, filename)
    return await _serve_m3u(request, refresh=bool(refresh))


async def _handle_legacy_iptv_m3u(
    prefix: str,
    filename: str,
    request: Request,
    refresh: int,
) -> Response:
    _ensure_iptv_enabled(request)
    _match_playlist_name(request, filename)
    store = request.app.state.store
    expected = store.get_legacy_prefix()
    if not expected:
        raise HTTPException(status_code=404, detail="Legacy IPTV route is not enabled")
    supplied = prefix.strip("/")
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="Invalid legacy IPTV prefix")
    return await _serve_m3u(request, refresh=bool(refresh))


@router.get("/{prefix:path}/share/file/{filename}.m3u")
async def get_legacy_iptv_m3u_share(
    prefix: str,
    filename: str,
    request: Request,
    refresh: int = Query(default=0),
) -> Response:
    return await _handle_legacy_iptv_m3u(prefix, f"{filename}.m3u", request, refresh)


@router.get("/{prefix:path}/api/file/{filename}.m3u")
async def get_legacy_iptv_m3u_api(
    prefix: str,
    filename: str,
    request: Request,
    refresh: int = Query(default=0),
) -> Response:
    return await _handle_legacy_iptv_m3u(prefix, f"{filename}.m3u", request, refresh)


@router.get("/{prefix:path}/download/file/{filename}.m3u")
async def get_legacy_iptv_m3u_download(
    prefix: str,
    filename: str,
    request: Request,
    refresh: int = Query(default=0),
) -> Response:
    return await _handle_legacy_iptv_m3u(prefix, f"{filename}.m3u", request, refresh)


@router.get("/api/iptv/status")
def get_iptv_status(request: Request) -> dict[str, Any]:
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    eff_base = rt.sub_base_url() if rt is not None else settings.sub_base_url
    base = eff_base or str(request.base_url).rstrip("/")
    status = dict(request.app.state.iptv.get_status())
    status["playlist_name"] = settings.iptv_playlist_name
    status["playlist_url"] = f"{base}/iptv/{settings.iptv_playlist_name}" if status.get("enabled") else ""
    return status


@router.post("/api/iptv/refresh")
async def refresh_iptv(request: Request) -> dict[str, Any]:
    iptv = _ensure_iptv_enabled(request)
    settings = request.app.state.settings
    rt = getattr(request.app.state, "runtime_settings", None)
    eff_base = rt.sub_base_url() if rt is not None else settings.sub_base_url
    base = eff_base or str(request.base_url).rstrip("/")
    try:
        _content, meta = await iptv.get_playlist(force_refresh=True)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"IPTV 刷新失败: {exc}") from exc
    out = dict(meta)
    out["playlist_name"] = settings.iptv_playlist_name
    out["playlist_url"] = f"{base}/iptv/{settings.iptv_playlist_name}"
    return out
