"""BandwagonHost (KiwiVM) & SolusVM VPS traffic quota monitor service.

Credentials are persisted strictly in SECRETS_DIR/vps_monitors.json (mode 0600, atomic write).
Usage snapshots are cached in DATA_DIR/cache/vps_usage_cache.json (15-min TTL).
Raw api_key / api_hash are NEVER returned in API responses or logs.
"""
from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import re
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .store import _atomic_write_json

logger = logging.getLogger("policy-panel.vps")

KIWIVM_API_URL = "https://api.64clouds.com/v1/getServiceInfo"
CACHE_TTL_SECONDS = 15 * 60  # 15 minutes

_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_XML_DECL_RE = re.compile(r"^\ufeff?\s*<\?xml[^>]*\?>", re.IGNORECASE)
_XML_LEAF_TAG_RE = re.compile(r"<([a-zA-Z0-9_-]+)>([^<]*)</\1>")
_HTML_SNIFF_RE = re.compile(r"<!doctype\s+html|<html[\s>]", re.IGNORECASE)


class VPSMonitorError(Exception):
    """Sanitized error from VPS quota provider (never includes secrets)."""


def mask_secret(val: str | None) -> str:
    s = (val or "").strip()
    if not s:
        return ""
    if len(s) >= 4:
        return "****" + s[-4:]
    return "****"


def _sanitize_error(exc: Exception, *secrets_to_strip: str) -> str:
    msg = str(exc) or exc.__class__.__name__
    for s in secrets_to_strip:
        if s:
            msg = msg.replace(s, "***")
    # Strip query string from any embedded URL to be extra safe
    msg = re.sub(r"(https?://[^\s?]+)\?[^\s'\"]+", r"\1?<redacted>", msg)
    return msg


def _make_slug_id(name: str, existing_ids: set[str], requested_id: str | None = None) -> str:
    if requested_id and requested_id.strip():
        base = _SLUG_RE.sub("-", requested_id.strip().lower()).strip("-")[:32]
    else:
        base = _SLUG_RE.sub("-", name.strip().lower()).strip("-")[:24]
    if not base:
        base = f"vps-{uuid.uuid4().hex[:8]}"
    candidate = base
    while candidate in existing_ids:
        candidate = f"{base[:20]}-{uuid.uuid4().hex[:4]}"
    return candidate


def _clean_solusvm_host(api_host: str) -> str:
    host = (api_host or "").strip()
    host = re.sub(r"^https?://", "", host, flags=re.IGNORECASE)
    host = host.split("/", 1)[0].strip()
    if not host or any(c in host for c in (" ", "@", "?", "#")):
        raise VPSMonitorError("SolusVM api_host 格式无效")
    return host


def parse_kiwivm_response(data: dict[str, Any], *, now_ts: float | None = None) -> dict[str, Any]:
    """Parse BandwagonHost KiwiVM getServiceInfo JSON into normalized usage snapshot."""
    if not isinstance(data, dict):
        raise VPSMonitorError("KiwiVM 返回数据格式异常")
    err_code = data.get("error", -1)
    if err_code != 0:
        err_msg = str(data.get("message") or f"error={err_code}")
        raise VPSMonitorError(f"KiwiVM API 错误 ({err_code}): {err_msg}")

    now_epoch = time.time() if now_ts is None else float(now_ts)
    multiplier = float(data.get("monthly_data_multiplier") or 1)
    if multiplier <= 0:
        multiplier = 1.0
    plan_bytes = int(data.get("plan_monthly_data") or 0)
    raw_used_bytes = int(data.get("data_counter") or 0)
    used_bytes = int(round(raw_used_bytes * multiplier))
    remaining_bytes = max(0, plan_bytes - used_bytes)
    used_pct = round((used_bytes / plan_bytes) * 100.0, 1) if plan_bytes > 0 else 0.0

    next_reset_ts = int(data.get("data_next_reset") or 0)
    if next_reset_ts > 0:
        next_reset_iso: str | None = datetime.fromtimestamp(next_reset_ts, tz=timezone.utc).isoformat()
        diff_sec = max(0.0, next_reset_ts - now_epoch)
        days_until_reset: int | None = int(math.ceil(diff_sec / 86400.0)) if diff_sec > 0 else 0
    else:
        next_reset_iso = None
        days_until_reset = None

    return {
        "provider": "kiwivm",
        "plan_bytes": plan_bytes,
        "raw_used_bytes": raw_used_bytes,
        "used_bytes": used_bytes,
        "remaining_bytes": remaining_bytes,
        "used_pct": used_pct,
        "multiplier": multiplier,
        "next_reset_ts": next_reset_ts,
        "next_reset_iso": next_reset_iso,
        "days_until_reset": days_until_reset,
        "datacenter": str(data.get("node_datacenter") or ""),
        "location": str(data.get("node_location") or ""),
        "plan": str(data.get("plan") or ""),
        "hostname": str(data.get("hostname") or ""),
        "suspended": bool(data.get("suspended")),
        "fetched_at": datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat(),
    }


def _extract_solusvm_tags(xml_text: str) -> dict[str, str]:
    """Extract leaf XML tags from either bare SolusVM fragments or root-wrapped XML (e.g. <ctrl>...</ctrl>)."""
    if _HTML_SNIFF_RE.search(xml_text):
        raise VPSMonitorError("非 SolusVM XML 响应（请确认 API Host 是否正确）")

    cleaned = _XML_DECL_RE.sub("", xml_text).strip()
    tags: dict[str, str] = {}
    try:
        root = ET.fromstring(f"<root>{cleaned}</root>")
        for elem in root.iter():
            if elem is root or len(elem) > 0:
                continue
            tag = elem.tag.rsplit("}", 1)[-1].lower()
            tags[tag] = (elem.text or "").strip()
    except ET.ParseError:
        for m in _XML_LEAF_TAG_RE.finditer(cleaned):
            tags[m.group(1).lower()] = m.group(2).strip()

    if "status" not in tags:
        raise VPSMonitorError("非 SolusVM XML 响应（请确认 API Host 是否正确）")
    return tags


def parse_solusvm_response(xml_text: str, *, now_ts: float | None = None) -> dict[str, Any]:
    """Parse SolusVM client API XML (bare fragment or root-wrapped like <ctrl>...</ctrl>)."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise VPSMonitorError("SolusVM 返回空响应")

    tags = _extract_solusvm_tags(xml_text)
    status = tags.get("status", "").lower()
    if status != "success":
        msg = tags.get("statusmsg") or "unknown error"
        raise VPSMonitorError(f"SolusVM API 错误: {msg}")

    bw_raw = tags.get("bw", "")
    parts = [p.strip() for p in bw_raw.split(",") if p.strip()]
    if len(parts) < 3:
        raise VPSMonitorError("SolusVM 响应缺少有效 <bw> 字段")

    try:
        plan_bytes = int(float(parts[0]))
        used_bytes = int(float(parts[1]))
        remaining_bytes = max(0, int(float(parts[2])))
        if len(parts) >= 4:
            used_pct = round(float(parts[3]), 1)
        else:
            used_pct = round((used_bytes / plan_bytes) * 100.0, 1) if plan_bytes > 0 else 0.0
    except ValueError as exc:
        raise VPSMonitorError("SolusVM <bw> 数值解析失败") from exc

    now_epoch = time.time() if now_ts is None else float(now_ts)
    return {
        "provider": "solusvm",
        "plan_bytes": plan_bytes,
        "raw_used_bytes": used_bytes,
        "used_bytes": used_bytes,
        "remaining_bytes": remaining_bytes,
        "used_pct": used_pct,
        "multiplier": 1.0,
        "next_reset_ts": 0,
        "next_reset_iso": None,
        "days_until_reset": None,
        "datacenter": "",
        "location": "",
        "plan": "",
        "hostname": tags.get("hostname", ""),
        "suspended": False,
        "fetched_at": datetime.fromtimestamp(now_epoch, tz=timezone.utc).isoformat(),
    }


async def fetch_kiwivm_usage(veid: str, api_key: str, *, timeout: float = 12.0) -> dict[str, Any]:
    veid_clean = (veid or "").strip()
    key_clean = (api_key or "").strip()
    if not veid_clean or not key_clean:
        raise VPSMonitorError("KiwiVM 监控需要提供 VEID 与 API Key")

    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(KIWIVM_API_URL, params={"veid": veid_clean, "api_key": key_clean})
        if resp.status_code != 200:
            raise VPSMonitorError(f"KiwiVM HTTP {resp.status_code}")
        data = resp.json()
    except VPSMonitorError:
        raise
    except Exception as exc:
        raise VPSMonitorError(f"请求 KiwiVM 失败: {_sanitize_error(exc, key_clean)}") from exc

    return parse_kiwivm_response(data)


async def fetch_solusvm_usage(
    api_host: str,
    api_key: str,
    api_hash: str,
    *,
    timeout: float = 12.0,
) -> dict[str, Any]:
    host_clean = _clean_solusvm_host(api_host)
    key_clean = (api_key or "").strip()
    hash_clean = (api_hash or "").strip()
    if not key_clean or not hash_clean:
        raise VPSMonitorError("SolusVM 监控需要提供 API Host、API Key 与 API Hash")

    url = f"https://{host_clean}/api/client/command.php"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(
                url,
                params={"key": key_clean, "hash": hash_clean, "action": "info", "bw": "true"},
            )
        if resp.status_code != 200:
            raise VPSMonitorError(f"SolusVM HTTP {resp.status_code}")
        text = resp.text
    except VPSMonitorError:
        raise
    except Exception as exc:
        raise VPSMonitorError(f"请求 SolusVM 失败: {_sanitize_error(exc, key_clean, hash_clean)}") from exc

    return parse_solusvm_response(text)


async def fetch_monitor_usage(monitor: dict[str, Any], *, timeout: float = 12.0) -> dict[str, Any]:
    provider = str(monitor.get("provider") or "kiwivm").lower()
    if provider == "kiwivm":
        return await fetch_kiwivm_usage(
            str(monitor.get("veid") or ""),
            str(monitor.get("api_key") or ""),
            timeout=timeout,
        )
    if provider == "solusvm":
        return await fetch_solusvm_usage(
            str(monitor.get("api_host") or ""),
            str(monitor.get("api_key") or ""),
            str(monitor.get("api_hash") or ""),
            timeout=timeout,
        )
    raise VPSMonitorError(f"不支持的 VPS 监控类型: {provider}")


class VPSMonitorService:
    """Manages VPS quota monitor configs (SECRETS_DIR) and cached usage snapshots (DATA_DIR/cache)."""

    def __init__(self, data_dir: Path, secrets_dir: Path) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.secrets_dir = Path(secrets_dir).resolve()
        self.monitors_path = self.secrets_dir / "vps_monitors.json"
        self.cache_path = self.data_dir / "cache" / "vps_usage_cache.json"
        self._lock = asyncio.Lock()

    # ---------------- Storage (0600 secrets + usage cache) ----------------

    def load_monitors_raw(self) -> list[dict[str, Any]]:
        if not self.monitors_path.is_file():
            return []
        try:
            data = json.loads(self.monitors_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("monitors"), list):
                return [m for m in data["monitors"] if isinstance(m, dict)]
            if isinstance(data, list):
                return [m for m in data if isinstance(m, dict)]
        except Exception as exc:
            logger.warning("Failed to read vps_monitors.json: %s", exc)
        return []

    def save_monitors_raw(self, monitors: list[dict[str, Any]]) -> None:
        self.secrets_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.secrets_dir, 0o700)
        except OSError:
            pass
        _atomic_write_json(self.monitors_path, {"monitors": monitors}, mode=0o600)

    def load_cache(self) -> dict[str, dict[str, Any]]:
        if not self.cache_path.is_file():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {k: v for k, v in data.items() if isinstance(v, dict)}
        except Exception as exc:
            logger.debug("Failed to read vps_usage_cache.json: %s", exc)
        return {}

    def save_cache(self, cache: dict[str, dict[str, Any]]) -> None:
        _atomic_write_json(self.cache_path, cache)

    # ---------------- Masking & Enriched Read ----------------

    def mask_monitor(
        self,
        monitor: dict[str, Any],
        cache_entry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        api_key = str(monitor.get("api_key") or "")
        api_hash = str(monitor.get("api_hash") or "")
        warn_pct = float(monitor.get("warn_threshold_pct") or 80.0)
        enabled = bool(monitor.get("enabled", True))

        usage = cache_entry.get("usage") if isinstance(cache_entry, dict) else None
        last_error = cache_entry.get("error") if isinstance(cache_entry, dict) else None
        fetched_ts = float(cache_entry.get("fetched_at_ts") or 0.0) if isinstance(cache_entry, dict) else 0.0
        stale = bool(not fetched_ts or (time.time() - fetched_ts) > CACHE_TTL_SECONDS)

        status = "disabled" if not enabled else "pending"
        if enabled:
            if isinstance(usage, dict):
                pct = float(usage.get("used_pct") or 0.0)
                if usage.get("suspended"):
                    status = "suspended"
                elif pct >= 95.0:
                    status = "critical"
                elif pct >= warn_pct:
                    status = "warn"
                else:
                    status = "ok"
            elif last_error:
                status = "error"

        return {
            "id": str(monitor.get("id") or ""),
            "name": str(monitor.get("name") or ""),
            "node_name": str(monitor.get("node_name") or ""),
            "provider": str(monitor.get("provider") or "kiwivm"),
            "veid": str(monitor.get("veid") or ""),
            "api_host": str(monitor.get("api_host") or ""),
            "has_api_key": bool(api_key),
            "api_key_masked": mask_secret(api_key),
            "has_api_hash": bool(api_hash),
            "api_hash_masked": mask_secret(api_hash),
            "warn_threshold_pct": warn_pct,
            "enabled": enabled,
            "created_at": monitor.get("created_at"),
            "updated_at": monitor.get("updated_at"),
            "usage": usage,
            "stale": stale,
            "last_error": last_error,
            "status": status,
        }

    def list_monitors(self) -> list[dict[str, Any]]:
        monitors = self.load_monitors_raw()
        cache = self.load_cache()
        return [self.mask_monitor(m, cache.get(str(m.get("id") or ""))) for m in monitors]

    def get_monitor_raw(self, monitor_id: str) -> dict[str, Any] | None:
        for m in self.load_monitors_raw():
            if m.get("id") == monitor_id:
                return m
        return None

    # ---------------- CRUD ----------------

    def _validate_monitor_fields(self, rec: dict[str, Any]) -> None:
        provider = rec.get("provider", "kiwivm")
        if provider == "kiwivm":
            if not str(rec.get("veid") or "").strip():
                raise ValueError("BandwagonHost KiwiVM 监控必须填写 VEID")
            if not str(rec.get("api_key") or "").strip():
                raise ValueError("BandwagonHost KiwiVM 监控必须填写 API Key")
        elif provider == "solusvm":
            _clean_solusvm_host(str(rec.get("api_host") or ""))
            if not str(rec.get("api_key") or "").strip():
                raise ValueError("SolusVM 监控必须填写 API Key")
            if not str(rec.get("api_hash") or "").strip():
                raise ValueError("SolusVM 监控必须填写 API Hash")
        else:
            raise ValueError(f"不支持的监控类型: {provider}")

    async def create_monitor(self, payload: dict[str, Any]) -> dict[str, Any]:
        now_iso = datetime.now(timezone.utc).isoformat()
        monitors = self.load_monitors_raw()
        existing_ids = {str(m.get("id") or "") for m in monitors}
        mid = _make_slug_id(str(payload.get("name") or ""), existing_ids, payload.get("id"))

        record: dict[str, Any] = {
            "id": mid,
            "name": str(payload["name"]).strip(),
            "node_name": str(payload.get("node_name") or "").strip(),
            "provider": str(payload.get("provider") or "kiwivm").strip().lower(),
            "veid": str(payload.get("veid") or "").strip(),
            "api_key": str(payload.get("api_key") or "").strip(),
            "api_hash": str(payload.get("api_hash") or "").strip(),
            "api_host": str(payload.get("api_host") or "").strip(),
            "warn_threshold_pct": float(payload.get("warn_threshold_pct") or 80.0),
            "enabled": bool(payload.get("enabled", True)),
            "created_at": now_iso,
            "updated_at": now_iso,
        }
        self._validate_monitor_fields(record)
        monitors.append(record)
        self.save_monitors_raw(monitors)

        if record["enabled"]:
            await self.refresh(monitor_id=mid, force=True)

        cache = self.load_cache()
        return self.mask_monitor(record, cache.get(mid))

    async def update_monitor(self, monitor_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        monitors = self.load_monitors_raw()
        target: dict[str, Any] | None = None
        for m in monitors:
            if m.get("id") == monitor_id:
                target = m
                break
        if target is None:
            raise KeyError(f"监控项 {monitor_id} 不存在")

        if payload.get("name") is not None:
            target["name"] = str(payload["name"]).strip()
        if payload.get("node_name") is not None:
            target["node_name"] = str(payload["node_name"]).strip()
        if payload.get("provider") is not None:
            target["provider"] = str(payload["provider"]).strip().lower()
        if payload.get("veid") is not None:
            target["veid"] = str(payload["veid"]).strip()
        if payload.get("api_host") is not None:
            target["api_host"] = str(payload["api_host"]).strip()
        # Preserve stored secrets when blank or omitted!
        if payload.get("api_key") is not None and str(payload["api_key"]).strip():
            target["api_key"] = str(payload["api_key"]).strip()
        if payload.get("api_hash") is not None and str(payload["api_hash"]).strip():
            target["api_hash"] = str(payload["api_hash"]).strip()
        if payload.get("warn_threshold_pct") is not None:
            target["warn_threshold_pct"] = float(payload["warn_threshold_pct"])
        if payload.get("enabled") is not None:
            target["enabled"] = bool(payload["enabled"])
        target["updated_at"] = datetime.now(timezone.utc).isoformat()

        self._validate_monitor_fields(target)
        self.save_monitors_raw(monitors)

        cache = self.load_cache()
        return self.mask_monitor(target, cache.get(monitor_id))

    def delete_monitor(self, monitor_id: str) -> bool:
        monitors = self.load_monitors_raw()
        kept = [m for m in monitors if m.get("id") != monitor_id]
        if len(kept) == len(monitors):
            return False
        self.save_monitors_raw(kept)
        cache = self.load_cache()
        if monitor_id in cache:
            del cache[monitor_id]
            self.save_cache(cache)
        return True

    # ---------------- Refresh & Test ----------------

    async def refresh(self, monitor_id: str | None = None, *, force: bool = True) -> list[dict[str, Any]]:
        async with self._lock:
            monitors = self.load_monitors_raw()
            cache = self.load_cache()
            now_ts = time.time()

            targets: list[dict[str, Any]] = []
            for m in monitors:
                mid = str(m.get("id") or "")
                if monitor_id is not None:
                    if mid == monitor_id:
                        targets.append(m)
                else:
                    if not m.get("enabled", True):
                        continue
                    existing = cache.get(mid)
                    if not force and existing and (now_ts - float(existing.get("fetched_at_ts") or 0.0)) < CACHE_TTL_SECONDS:
                        continue
                    targets.append(m)

            if not targets:
                return self.list_monitors()

            sem = asyncio.Semaphore(4)

            async def _fetch_one(mon: dict[str, Any]) -> tuple[str, dict[str, Any] | None, str | None]:
                mid = str(mon.get("id") or "")
                async with sem:
                    try:
                        usage = await fetch_monitor_usage(mon)
                        return mid, usage, None
                    except Exception as exc:
                        err = _sanitize_error(exc, str(mon.get("api_key") or ""), str(mon.get("api_hash") or ""))
                        logger.warning("VPS monitor %s (%s) refresh failed: %s", mid, mon.get("provider"), err)
                        return mid, None, err

            results = await asyncio.gather(*(_fetch_one(m) for m in targets))
            fetched_now = time.time()
            for mid, usage, err in results:
                prev = cache.get(mid) if isinstance(cache.get(mid), dict) else {}
                if usage is not None:
                    cache[mid] = {
                        "usage": usage,
                        "fetched_at_ts": fetched_now,
                        "error": None,
                    }
                else:
                    # Keep previous cached usage on transient network errors
                    cache[mid] = {
                        "usage": prev.get("usage"),
                        "fetched_at_ts": prev.get("fetched_at_ts", 0.0),
                        "error": err,
                    }

            self.save_cache(cache)
            return [self.mask_monitor(m, cache.get(str(m.get("id") or ""))) for m in monitors]

    async def test_credentials(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Test unsaved or saved monitor credentials without persisting or leaking secrets."""
        existing = self.get_monitor_raw(str(payload.get("id") or "")) if payload.get("id") else None
        provider = str(payload.get("provider") or (existing or {}).get("provider") or "kiwivm").strip().lower()
        veid = str(payload.get("veid") or "").strip() or str((existing or {}).get("veid") or "").strip()
        api_host = str(payload.get("api_host") or "").strip() or str((existing or {}).get("api_host") or "").strip()
        api_key = str(payload.get("api_key") or "").strip() or str((existing or {}).get("api_key") or "").strip()
        api_hash = str(payload.get("api_hash") or "").strip() or str((existing or {}).get("api_hash") or "").strip()

        candidate = {
            "provider": provider,
            "veid": veid,
            "api_host": api_host,
            "api_key": api_key,
            "api_hash": api_hash,
        }
        try:
            usage = await fetch_monitor_usage(candidate)
            return {"ok": True, "usage": usage}
        except Exception as exc:
            err = _sanitize_error(exc, api_key, api_hash)
            return {"ok": False, "error": err}
