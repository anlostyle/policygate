"""Optional IPTV multicast M3U playlist builder & 6-hour cached service.

Disabled by default unless both IPTV_MSD and IPTV_SOURCE_URL are configured.
"""
from __future__ import annotations

import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

DEFAULT_SOURCE_URL = ""
DEFAULT_MSD = ""
CACHE_TTL_SECONDS = 6 * 3600

SHANGHAI_LOCAL_NAMES: set[str] = {
    "都市频道",
    "哈哈炫动",
    "东方影视",
    "新闻综合",
    "五星体育",
    "第一财经",
    "上海教育",
    "东方财经",
    "金色学堂",
    "游戏风云",
    "生活时尚",
    "动漫秀场",
    "乐游",
    "都市剧场",
    "法治天地",
    "多彩文体",
    "快乐垂钓",
}

HDR_VARIANTS: list[dict[str, str]] = [
    {"afterName": "北京卫视", "name": "北京卫视4K HDR", "ip": "233.18.204.209"},
    {"afterName": "广东卫视", "name": "广东卫视4K HDR", "ip": "233.18.204.218"},
    {"afterName": "深圳卫视", "name": "深圳卫视4K HDR", "ip": "233.18.204.219"},
]

CCTV_ORDER_MAP: dict[str, int] = {
    "CCTV-1": 1,
    "CCTV-2": 2,
    "CCTV-3": 3,
    "CCTV-4": 4,
    "CCTV-5": 5,
    "CCTV-5+": 6,
    "CCTV-6": 7,
    "CCTV-7": 8,
    "CCTV-8": 9,
    "CCTV-9": 10,
    "CCTV-10": 11,
    "CCTV-11": 12,
    "CCTV-12": 13,
    "CCTV-13": 14,
    "CCTV-14": 15,
    "CCTV-15": 16,
    "CCTV-17": 17,
    "CCTV-4K": 18,
    "CGTN": 19,
}

_RE_GROUP_TITLE = re.compile(r'group-title="([^"]*)"', re.IGNORECASE)
_RE_TRAILING_HD = re.compile(r"HD$", re.IGNORECASE)
_RE_CCTV = re.compile(r"^CCTV(?:[-\d+K ]|$)", re.IGNORECASE)
_RE_SH_UDP = re.compile(r"^udp://@233\.18\.204\.\d+:5140$")


def _parse_group_title(info: str) -> str:
    m = _RE_GROUP_TITLE.search(info)
    return m.group(1).strip() if m else ""


def _normalize_name(name: str) -> str:
    return _RE_TRAILING_HD.sub("", name).strip()


def _rewrite_info_name(info: str, new_name: str) -> str:
    idx = info.rfind(",")
    if idx == -1:
        return info
    return info[: idx + 1] + new_name


def _rewrite_info_attr(info: str, attr: str, new_value: str) -> str:
    pattern = re.compile(rf'({re.escape(attr)}=")([^"]*)(")', re.IGNORECASE)
    if pattern.search(info):
        return pattern.sub(lambda m: f"{m.group(1)}{new_value}{m.group(3)}", info, count=1)
    return info


def _get_cctv_order(name: str) -> int:
    return CCTV_ORDER_MAP.get(name, 1000)


def _get_bucket(entry: dict[str, str]) -> str:
    if _RE_CCTV.search(entry["name"]) or entry["name"] == "CGTN":
        return "cctv"
    if entry["groupTitle"] == "卫视":
        return "satellite"
    if entry["name"] in SHANGHAI_LOCAL_NAMES:
        return "local"
    return "other"


def _make_variant_entry(base_entry: dict[str, str], variant: dict[str, str], msd: str) -> dict[str, str]:
    info = _rewrite_info_attr(base_entry["info"], "tvg-name", variant["name"])
    info = _rewrite_info_name(info, variant["name"])
    return {
        "info": info,
        "url": f"http://{msd}/udp/{variant['ip']}:5140",
        "name": variant["name"],
        "groupTitle": base_entry["groupTitle"],
    }


def transform_m3u(raw_body: str, msd: str = DEFAULT_MSD) -> str:
    """Transform upstream Shanghai Telecom M3U into grouped, normalized, HDR-augmented playlist."""
    lines = raw_body.replace("\r", "").split("\n")
    header = lines[0] if (lines and lines[0].startswith("#EXTM3U")) else "#EXTM3U"

    entries: list[dict[str, str]] = []
    i = 1
    while i < len(lines):
        info = (lines[i] if i < len(lines) else "").strip()
        url = (lines[i + 1] if (i + 1) < len(lines) else "").strip()
        if not info.startswith("#EXTINF:"):
            i += 1
            continue

        if _RE_SH_UDP.match(url):
            parts = info.split(",")
            raw_name = ",".join(parts[1:]).strip() if len(parts) > 1 else ""
            name = _normalize_name(raw_name)
            entries.append({
                "info": _rewrite_info_name(info, name),
                "url": url.replace("udp://@", f"http://{msd}/udp/", 1),
                "name": name,
                "groupTitle": _parse_group_title(info),
            })
        i += 2

    buckets: dict[str, list[dict[str, str]]] = {
        "cctv": [],
        "satellite": [],
        "local": [],
        "other": [],
    }
    for entry in entries:
        buckets[_get_bucket(entry)].append(entry)

    buckets["cctv"].sort(key=lambda e: (_get_cctv_order(e["name"]), e["name"]))

    ordered = buckets["cctv"] + buckets["satellite"] + buckets["local"] + buckets["other"]

    variants_by_after: dict[str, list[dict[str, str]]] = {}
    for variant in HDR_VARIANTS:
        variants_by_after.setdefault(variant["afterName"], []).append(variant)

    out: list[str] = [header]
    inserted_variants: set[str] = set()
    for entry in ordered:
        out.append("")
        out.append(entry["info"])
        out.append(entry["url"])
        for variant in variants_by_after.get(entry["name"], []):
            ve = _make_variant_entry(entry, variant, msd)
            out.append("")
            out.append(ve["info"])
            out.append(ve["url"])
            inserted_variants.add(variant["name"])

    for variant in HDR_VARIANTS:
        if variant["name"] in inserted_variants:
            continue
        out.append("")
        out.append(f'#EXTINF:-1 group-title="卫视",{variant["name"]}')
        out.append(f"http://{msd}/udp/{variant['ip']}:5140")

    return "\n".join(out) + "\n"


def _count_channels(m3u_text: str) -> int:
    return sum(1 for line in m3u_text.splitlines() if line.startswith("#EXTINF:"))


@dataclass
class _MemCache:
    content: str
    fetched_at: float
    channel_count: int


class IPTVService:
    def __init__(
        self,
        data_dir: Path,
        msd: str = DEFAULT_MSD,
        source_url: str = DEFAULT_SOURCE_URL,
        ttl_seconds: int = CACHE_TTL_SECONDS,
    ) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.msd = msd
        self.source_url = source_url
        self.ttl_seconds = ttl_seconds
        self.cache_path = self.data_dir / "iptv_cache.m3u"
        self.meta_path = self.data_dir / "iptv_cache.meta.json"
        self._mem: _MemCache | None = None
        self._last_error: str = ""
        if self.is_enabled:
            self._load_disk_cache()

    @property
    def is_enabled(self) -> bool:
        return bool((self.msd or "").strip() and (self.source_url or "").strip())

    def _load_disk_cache(self) -> None:
        if not self.cache_path.is_file():
            return
        try:
            content = self.cache_path.read_text(encoding="utf-8")
            fetched_at = self.cache_path.stat().st_mtime
            if self.meta_path.is_file():
                meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
                if isinstance(meta.get("fetched_at"), (int, float)):
                    fetched_at = float(meta["fetched_at"])
            self._mem = _MemCache(
                content=content,
                fetched_at=fetched_at,
                channel_count=_count_channels(content),
            )
        except Exception:
            pass

    def _save_disk_cache(self, content: str, fetched_at: float) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.cache_path.with_suffix(f".tmp-{uuid.uuid4().hex[:8]}")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, self.cache_path)

        meta_tmp = self.meta_path.with_suffix(f".tmp-{uuid.uuid4().hex[:8]}")
        meta_tmp.write_text(
            json.dumps(
                {
                    "fetched_at": fetched_at,
                    "updated_at": datetime.fromtimestamp(fetched_at, tz=timezone.utc).isoformat(),
                    "channel_count": _count_channels(content),
                    "msd": self.msd,
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        os.replace(meta_tmp, self.meta_path)

    async def _fetch_upstream(self) -> str:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
            resp = await client.get(
                self.source_url,
                headers={"User-Agent": "PolicyGate-IPTV-Builder/1.0"},
            )
            if resp.status_code != 200:
                raise RuntimeError(f"fetch upstream failed: {resp.status_code}")
            return resp.text

    async def get_playlist(self, force_refresh: bool = False) -> tuple[str, dict[str, Any]]:
        if not self.is_enabled:
            raise RuntimeError("IPTV module is disabled (IPTV_MSD or IPTV_SOURCE_URL not configured)")
        now = time.time()
        if not force_refresh and self._mem is not None and (now - self._mem.fetched_at) < self.ttl_seconds:
            return self._mem.content, {"cache": "hit", **self.get_status()}

        try:
            raw = await self._fetch_upstream()
            built = transform_m3u(raw, msd=self.msd)
            fetched_at = time.time()
            self._mem = _MemCache(content=built, fetched_at=fetched_at, channel_count=_count_channels(built))
            self._last_error = ""
            self._save_disk_cache(built, fetched_at)
            return built, {"cache": "refreshed", **self.get_status()}
        except Exception as exc:
            self._last_error = str(exc)
            # Fallback to disk/memory cache if available
            if self._mem is None:
                self._load_disk_cache()
            if self._mem is not None:
                return self._mem.content, {"cache": "stale_fallback", **self.get_status()}
            raise

    def get_status(self) -> dict[str, Any]:
        if not self.is_enabled:
            return {
                "enabled": False,
                "cached": False,
                "stale": False,
                "channel_count": 0,
                "updated_at": None,
                "expires_at": None,
                "msd": "",
                "source_url": "",
                "last_error": None,
            }
        if self._mem is None:
            self._load_disk_cache()
        now = time.time()
        if self._mem is None:
            return {
                "enabled": True,
                "cached": False,
                "stale": False,
                "channel_count": 0,
                "updated_at": None,
                "expires_at": None,
                "msd": self.msd,
                "source_url": self.source_url,
                "last_error": self._last_error or None,
            }
        expires_at = self._mem.fetched_at + self.ttl_seconds
        return {
            "enabled": True,
            "cached": True,
            "stale": now >= expires_at,
            "channel_count": self._mem.channel_count,
            "updated_at": datetime.fromtimestamp(self._mem.fetched_at, tz=timezone.utc).isoformat(),
            "expires_at": datetime.fromtimestamp(expires_at, tz=timezone.utc).isoformat(),
            "msd": self.msd,
            "source_url": self.source_url,
            "last_error": self._last_error or None,
        }
