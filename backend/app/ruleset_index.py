"""Local ruleset content index (MetaCubeX geosite.dat + blackmatrix7 Surge catalog).

Provides:
- Pure-Python V2Ray protobuf decoder for MetaCubeX geosite.dat (no extra dependencies)
- Fast inverted indexes (exact/suffix/keyword/regex) for sub-10ms reverse domain lookup
- Category matching with @attr / @!attr support for real test_domain simulation
- blackmatrix7 Surge directory catalog pairing & on-demand .list content verification
- Fuzzy name + domain content search for the frontend Geosite autocomplete UI
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

from .compiler import B7, SURGE_AI_CATEGORIES, SURGE_CATEGORY_MAP, normalize_domain_input

GEOSITE_DIRECT_URL = "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat"
GH_PROXY_PREFIX = os.environ.get("GITHUB_PROXY_PREFIX", "").strip()
SURGE_TREE_API = "https://api.github.com/repos/blackmatrix7/ios_rule_script/git/trees/master"
SURGE_CONTENTS_API = "https://api.github.com/repos/blackmatrix7/ios_rule_script/contents/rule/Surge"

SURGE_CATALOG_TTL_SECONDS = 24 * 3600
SURGE_LIST_CACHE_TTL_SECONDS = 600
BROAD_DOMAIN_THRESHOLD = 5000

BROAD_CATEGORIES: set[str] = {
    "cn",
    "geolocation-cn",
    "geolocation-!cn",
    "private",
    "tld-cn",
    "tld-!cn",
    "category-ads",
    "category-ads-all",
    "category-porn",
    "gfw",
}

# Helpful explicit pairings for popular categories whose blackmatrix7 directory name differs
SURGE_ALIASES: dict[str, str] = {
    "google-gemini": "Gemini",
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "claude": "Claude",
    "bilibili": "BiliBili",
    "spotify": "Spotify",
    "disney": "Disney",
    "twitter": "Twitter",
    "x": "Twitter",
    "discord": "Discord",
    "twitch": "Twitch",
    "reddit": "Reddit",
    "wikipedia": "Wikipedia",
    "docker": "Docker",
    "cloudflare": "Cloudflare",
    "amazon": "Amazon",
    "ebay": "eBay",
    "binance": "Binance",
    "okx": "OKX",
    "epicgames": "Epic",
    "blizzard": "Blizzard",
    "xbox": "Xbox",
    "playstation": "PlayStation",
    "nintendo": "Nintendo",
    "bahamut": "Bahamut",
    "pixiv": "Pixiv",
    "dmm": "DMM",
    "niconico": "Niconico",
    "douyin": "DouYin",
    "weibo": "Weibo",
    "zhihu": "Zhihu",
    "wechat": "WeChat",
    "tencent": "Tencent",
    "alibaba": "Alibaba",
    "bytedance": "ByteDance",
    "jd": "JingDong",
    "iqiyi": "iQIYI",
    "youku": "Youku",
    "netease": "NetEase",
}

# V2Ray geosite Domain.Type enum
DOMAIN_PLAIN = 0       # keyword
DOMAIN_REGEX = 1       # regex
DOMAIN_ROOT = 2        # domain_suffix
DOMAIN_FULL = 3        # exact domain

TYPE_LABELS = {
    DOMAIN_PLAIN: "keyword",
    DOMAIN_REGEX: "regex",
    DOMAIN_ROOT: "suffix",
    DOMAIN_FULL: "full",
}


# ---------------------------------------------------------------------------
# Pure-Python Protobuf Decoder for V2Ray GeoSiteList
# ---------------------------------------------------------------------------

def _read_varint(buf: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < end:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            raise ValueError("Malformed protobuf varint")
    raise ValueError("Truncated protobuf varint")


def _skip_field(buf: bytes | memoryview, pos: int, end: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _read_varint(buf, pos, end)
        return pos
    if wire_type == 1:
        return pos + 8
    if wire_type == 2:
        length, pos = _read_varint(buf, pos, end)
        return pos + length
    if wire_type == 5:
        return pos + 4
    raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def _decode_attribute(buf: memoryview, start: int, end: int) -> str:
    pos = start
    key = ""
    while pos < end:
        tag, pos = _read_varint(buf, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 1 and wire_type == 2:
            length, pos = _read_varint(buf, pos, end)
            key = bytes(buf[pos : pos + length]).decode("utf-8", errors="replace").strip().lower()
            pos += length
        else:
            pos = _skip_field(buf, pos, end, wire_type)
    return key


def _decode_domain(buf: memoryview, start: int, end: int, attr_intern: dict[tuple[str, ...], tuple[str, ...]]) -> tuple[int, str, tuple[str, ...]]:
    pos = start
    dtype = DOMAIN_PLAIN
    value = ""
    attrs: list[str] | None = None
    while pos < end:
        tag, pos = _read_varint(buf, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 1 and wire_type == 0:
            dtype, pos = _read_varint(buf, pos, end)
        elif field_num == 2 and wire_type == 2:
            length, pos = _read_varint(buf, pos, end)
            value = bytes(buf[pos : pos + length]).decode("utf-8", errors="replace").strip()
            pos += length
        elif field_num == 3 and wire_type == 2:
            length, pos = _read_varint(buf, pos, end)
            k = _decode_attribute(buf, pos, pos + length)
            if k:
                if attrs is None:
                    attrs = [k]
                else:
                    attrs.append(k)
            pos += length
        else:
            pos = _skip_field(buf, pos, end, wire_type)
    if attrs is None:
        attr_tuple: tuple[str, ...] = ()
    else:
        key_t = tuple(attrs)
        attr_tuple = attr_intern.setdefault(key_t, key_t)
    return dtype, value, attr_tuple


def decode_geosite_dat(raw: bytes) -> dict[str, list[tuple[int, str, tuple[str, ...]]]]:
    """Decode V2Ray/MetaCubeX geosite.dat protobuf bytes -> {category_lower: [(type, value, attrs), ...]}."""
    mv = memoryview(raw)
    total = len(mv)
    pos = 0
    categories: dict[str, list[tuple[int, str, tuple[str, ...]]]] = {}
    attr_intern: dict[tuple[str, ...], tuple[str, ...]] = {}

    while pos < total:
        tag, pos = _read_varint(mv, pos, total)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 1 and wire_type == 2:
            length, pos = _read_varint(mv, pos, total)
            entry_end = pos + length
            epos = pos
            country_code = ""
            domains: list[tuple[int, str, tuple[str, ...]]] = []
            while epos < entry_end:
                etag, epos = _read_varint(mv, epos, entry_end)
                efield = etag >> 3
                ewire = etag & 0x07
                if efield == 1 and ewire == 2:
                    clen, epos = _read_varint(mv, epos, entry_end)
                    country_code = bytes(mv[epos : epos + clen]).decode("utf-8", errors="replace").strip().lower()
                    epos += clen
                elif efield == 2 and ewire == 2:
                    dlen, epos = _read_varint(mv, epos, entry_end)
                    dom = _decode_domain(mv, epos, epos + dlen, attr_intern)
                    if dom[1]:
                        domains.append(dom)
                    epos += dlen
                else:
                    epos = _skip_field(mv, epos, entry_end, ewire)
            if country_code:
                existing = categories.get(country_code)
                if existing is not None:
                    existing.extend(domains)
                else:
                    categories[country_code] = domains
            pos = entry_end
        else:
            pos = _skip_field(mv, pos, total, wire_type)

    return categories


# ---------------------------------------------------------------------------
# Fast per-category matcher & RulesetIndex service
# ---------------------------------------------------------------------------

@dataclass
class _CategoryMatcher:
    full_set: frozenset[str]
    suffix_set: frozenset[str]
    keywords: tuple[str, ...]
    regexes: tuple[tuple[re.Pattern[str], str], ...]


def _norm_key(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", s.lower())


def _host_suffix_chain(host: str) -> list[str]:
    """Return ['a.b.example.com', 'b.example.com', 'example.com', 'com']."""
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp-{uuid.uuid4().hex[:8]}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _atomic_write_json(path: Path, data: Any) -> None:
    _atomic_write_bytes(path, (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def compute_next_refresh_at(refresh_time: str = "04:30", now: datetime | None = None) -> datetime:
    """Compute next local wall-clock occurrence of HH:MM (today if future, else tomorrow)."""
    cur = now if now is not None else datetime.now().astimezone()
    hh, mm = 4, 30
    m = re.match(r"^\s*(\d{1,2}):(\d{2})\s*$", str(refresh_time or ""))
    if m:
        h_val, m_val = int(m.group(1)), int(m.group(2))
        if 0 <= h_val <= 23 and 0 <= m_val <= 59:
            hh, mm = h_val, m_val
    candidate = cur.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if candidate <= cur:
        candidate = candidate + timedelta(days=1)
    return candidate


class RulesetIndex:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.cache_dir = self.data_dir / "cache"
        self.geosite_path = self.cache_dir / "geosite.dat"
        self.surge_catalog_path = self.cache_dir / "surge_catalog.json"
        self.meta_path = self.cache_dir / "index_meta.json"

        # Geosite data
        self._categories: dict[str, list[tuple[int, str, tuple[str, ...]]]] = {}
        self._category_counts: dict[str, int] = {}
        self._full_index: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
        self._suffix_index: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
        self._keyword_entries: list[tuple[str, str, tuple[str, ...]]] = []
        self._regex_entries: list[tuple[re.Pattern[str], str, str, tuple[str, ...]]] = []
        self._matcher_cache: dict[str, _CategoryMatcher] = {}

        # Surge catalog
        self._surge_names: list[str] = []
        self._surge_lower_map: dict[str, str] = {}
        self._surge_norm_map: dict[str, str] = {}
        self._surge_list_cache: dict[str, tuple[float, dict[str, Any]]] = {}

        # Status metadata
        self._geosite_updated_at: str | None = None
        self._geosite_size_bytes: int = 0
        self._surge_updated_at: str | None = None
        self._last_error: str | None = None
        self._refreshing: bool = False
        self._refresh_lock = asyncio.Lock()

        # Daily auto-refresh schedule metadata
        self.auto_refresh_enabled: bool = False
        self.auto_refresh_time: str = "04:30"
        self.next_auto_refresh_at: str | None = None

        self.load_from_disk()

    def configure_auto_refresh(self, enabled: bool, refresh_time: str = "04:30") -> None:
        self.auto_refresh_enabled = bool(enabled)
        self.auto_refresh_time = refresh_time.strip() or "04:30"
        self.next_auto_refresh_at = (
            compute_next_refresh_at(self.auto_refresh_time).isoformat() if self.auto_refresh_enabled else None
        )

    def record_error(self, message: str) -> None:
        self._last_error = message

    def is_cache_stale(self, max_age_seconds: int = 24 * 3600) -> bool:
        if not self.is_geosite_ready or not self.is_surge_ready:
            return True
        now = time.time()
        for p in (self.geosite_path, self.surge_catalog_path):
            if not p.is_file() or (now - p.stat().st_mtime) > max_age_seconds:
                return True
        return False

    @property
    def is_geosite_ready(self) -> bool:
        return len(self._categories) > 0

    @property
    def is_surge_ready(self) -> bool:
        return len(self._surge_names) > 0

    def _build_indexes(self, categories: dict[str, list[tuple[int, str, tuple[str, ...]]]]) -> None:
        full_idx: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
        suffix_idx: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
        kw_entries: list[tuple[str, str, tuple[str, ...]]] = []
        rx_entries: list[tuple[re.Pattern[str], str, str, tuple[str, ...]]] = []
        counts: dict[str, int] = {}
        compiled_rx_cache: dict[str, re.Pattern[str] | None] = {}

        for cat, domains in categories.items():
            counts[cat] = len(domains)
            for dtype, val, attrs in domains:
                low = val.lower()
                if dtype == DOMAIN_FULL:
                    full_idx.setdefault(low, []).append((cat, attrs))
                elif dtype == DOMAIN_ROOT:
                    suffix_idx.setdefault(low, []).append((cat, attrs))
                elif dtype == DOMAIN_PLAIN:
                    kw_entries.append((low, cat, attrs))
                elif dtype == DOMAIN_REGEX:
                    pat = compiled_rx_cache.get(val)
                    if val not in compiled_rx_cache:
                        try:
                            pat = re.compile(val, re.IGNORECASE)
                        except re.error:
                            pat = None
                        compiled_rx_cache[val] = pat
                    if pat is not None:
                        rx_entries.append((pat, val, cat, attrs))

        self._categories = categories
        self._category_counts = counts
        self._full_index = full_idx
        self._suffix_index = suffix_idx
        self._keyword_entries = kw_entries
        self._regex_entries = rx_entries
        self._matcher_cache.clear()

    def _set_surge_catalog(self, names: list[str], updated_at: str | None = None) -> None:
        unique = sorted({n.strip() for n in names if n and n.strip()}, key=lambda s: s.lower())
        lower_map: dict[str, str] = {}
        norm_map: dict[str, str] = {}
        for n in unique:
            lower_map.setdefault(n.lower(), n)
            norm_map.setdefault(_norm_key(n), n)
        self._surge_names = unique
        self._surge_lower_map = lower_map
        self._surge_norm_map = norm_map
        if updated_at:
            self._surge_updated_at = updated_at

    def load_from_disk(self) -> None:
        meta: dict[str, Any] = {}
        if self.meta_path.is_file():
            try:
                meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            except Exception:
                meta = {}

        if self.geosite_path.is_file():
            try:
                raw = self.geosite_path.read_bytes()
                cats = decode_geosite_dat(raw)
                self._build_indexes(cats)
                self._geosite_size_bytes = len(raw)
                self._geosite_updated_at = meta.get("geosite_updated_at") or datetime.fromtimestamp(
                    self.geosite_path.stat().st_mtime, tz=timezone.utc
                ).isoformat()
            except Exception as exc:
                self._last_error = f"geosite.dat load error: {exc}"

        if self.surge_catalog_path.is_file():
            try:
                data = json.loads(self.surge_catalog_path.read_text(encoding="utf-8"))
                names = data.get("names") if isinstance(data, dict) else (data if isinstance(data, list) else [])
                ts = data.get("updated_at") if isinstance(data, dict) else meta.get("surge_updated_at")
                self._set_surge_catalog(list(names or []), updated_at=ts)
            except Exception as exc:
                self._last_error = f"surge_catalog load error: {exc}"

    def _save_meta(self) -> None:
        _atomic_write_json(
            self.meta_path,
            {
                "geosite_updated_at": self._geosite_updated_at,
                "geosite_size_bytes": self._geosite_size_bytes,
                "geosite_categories": len(self._categories),
                "surge_updated_at": self._surge_updated_at,
                "surge_lists": len(self._surge_names),
            },
        )

    def load_geosite_bytes(self, raw: bytes) -> None:
        """Load raw geosite.dat bytes directly (used by downloader and unit tests)."""
        cats = decode_geosite_dat(raw)
        if not cats:
            raise ValueError("Decoded geosite.dat contained 0 categories")
        _atomic_write_bytes(self.geosite_path, raw)
        self._build_indexes(cats)
        self._geosite_size_bytes = len(raw)
        self._geosite_updated_at = datetime.now(timezone.utc).isoformat()
        self._save_meta()

    def load_surge_catalog_names(self, names: list[str]) -> None:
        """Store blackmatrix7 Surge list directory names (used by downloader and unit tests)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        self._set_surge_catalog(names, updated_at=now_iso)
        _atomic_write_json(self.surge_catalog_path, {"updated_at": now_iso, "names": self._surge_names})
        self._save_meta()

    async def _download_geosite_dat(self) -> bytes:
        proxy_prefix = (os.environ.get("GITHUB_PROXY_PREFIX", "") or GH_PROXY_PREFIX).strip()
        urls = [GEOSITE_DIRECT_URL]
        if proxy_prefix:
            if not proxy_prefix.endswith("/"):
                proxy_prefix += "/"
            urls.append(f"{proxy_prefix}{GEOSITE_DIRECT_URL}")
        last_exc: Exception | None = None
        async with httpx.AsyncClient(follow_redirects=True, timeout=45.0) as client:
            for url in urls:
                try:
                    resp = await client.get(url, headers={"User-Agent": "Policy-Panel-RulesetIndex/1.0"})
                    if resp.status_code == 200 and len(resp.content) > 1024:
                        return resp.content
                    last_exc = RuntimeError(f"HTTP {resp.status_code} from {url}")
                except Exception as exc:
                    last_exc = exc
        raise RuntimeError(f"Failed to download geosite.dat: {last_exc}")

    async def _download_surge_catalog(self) -> list[str]:
        headers = {
            "User-Agent": "Policy-Panel-RulesetIndex/1.0",
            "Accept": "application/vnd.github+json",
        }
        async with httpx.AsyncClient(follow_redirects=True, timeout=25.0) as client:
            # Strategy 1: Git trees walk (handles >1000 dirs cleanly)
            try:
                r_root = await client.get(SURGE_TREE_API, headers=headers)
                if r_root.status_code == 200:
                    root_tree = r_root.json().get("tree") or []
                    rule_node = next((x for x in root_tree if x.get("path") == "rule" and x.get("type") == "tree"), None)
                    if rule_node and rule_node.get("url"):
                        r_rule = await client.get(rule_node["url"], headers=headers)
                        if r_rule.status_code == 200:
                            rule_tree = r_rule.json().get("tree") or []
                            surge_node = next((x for x in rule_tree if x.get("path") == "Surge" and x.get("type") == "tree"), None)
                            if surge_node and surge_node.get("url"):
                                r_surge = await client.get(surge_node["url"], headers=headers)
                                if r_surge.status_code == 200:
                                    surge_tree = r_surge.json().get("tree") or []
                                    names = [x["path"] for x in surge_tree if x.get("type") == "tree" and x.get("path")]
                                    if names:
                                        return names
            except Exception:
                pass

            # Strategy 2: GitHub contents API fallback
            r_cnt = await client.get(SURGE_CONTENTS_API, headers=headers)
            if r_cnt.status_code == 200:
                items = r_cnt.json()
                if isinstance(items, list):
                    names = [x["name"] for x in items if x.get("type") == "dir" and x.get("name")]
                    if names:
                        return names
            raise RuntimeError(f"Failed to fetch blackmatrix7 Surge catalog (HTTP {r_cnt.status_code})")

    async def refresh_all(self, force: bool = True) -> dict[str, Any]:
        """Download and rebuild geosite.dat + blackmatrix7 Surge catalog."""
        async with self._refresh_lock:
            self._refreshing = True
            errors: list[str] = []
            try:
                # 1. geosite.dat
                if force or not self.is_geosite_ready:
                    try:
                        raw = await self._download_geosite_dat()
                        await asyncio.to_thread(self.load_geosite_bytes, raw)
                    except Exception as exc:
                        errors.append(f"geosite.dat: {exc}")

                # 2. blackmatrix7 Surge catalog (24h cache unless force)
                surge_stale = True
                if not force and self.is_surge_ready and self.surge_catalog_path.is_file():
                    age = time.time() - self.surge_catalog_path.stat().st_mtime
                    surge_stale = age > SURGE_CATALOG_TTL_SECONDS

                if force or not self.is_surge_ready or surge_stale:
                    try:
                        names = await self._download_surge_catalog()
                        await asyncio.to_thread(self.load_surge_catalog_names, names)
                    except Exception as exc:
                        errors.append(f"surge_catalog: {exc}")

                self._last_error = "; ".join(errors) if errors else None
            finally:
                self._refreshing = False
            return self.get_status()

    def get_status(self) -> dict[str, Any]:
        total_domains = sum(self._category_counts.values())
        return {
            "geosite_ready": self.is_geosite_ready,
            "surge_ready": self.is_surge_ready,
            "refreshing": self._refreshing,
            "geosite_categories": len(self._categories),
            "geosite_domains": total_domains,
            "geosite_size_bytes": self._geosite_size_bytes,
            "geosite_updated_at": self._geosite_updated_at,
            "surge_lists": len(self._surge_names),
            "surge_updated_at": self._surge_updated_at,
            "auto_refresh_enabled": self.auto_refresh_enabled,
            "auto_refresh_time": self.auto_refresh_time,
            "next_auto_refresh_at": self.next_auto_refresh_at,
            "last_error": self._last_error,
        }

    # -----------------------------------------------------------------------
    # Category Matching (for real test_domain simulation)
    # -----------------------------------------------------------------------

    def _split_category_expr(self, category_expr: str) -> tuple[str, str | None, bool]:
        """Parse 'steam@cn' -> ('steam', 'cn', False); 'foo@!cn' -> ('foo', 'cn', True).
        If the full string exists directly in _categories (e.g. 'category-ai-!cn'), returns (expr, None, False).
        """
        cat = category_expr.strip().lower()
        if cat in self._categories:
            return cat, None, False
        if "@" in cat:
            base, attr = cat.split("@", 1)
            if attr.startswith("!"):
                return base, attr[1:], True
            return base, attr, False
        return cat, None, False

    def has_category(self, category_expr: str) -> bool:
        base, _, _ = self._split_category_expr(category_expr)
        return base in self._categories

    def _get_category_matcher(self, category_expr: str) -> _CategoryMatcher | None:
        key = category_expr.strip().lower()
        cached = self._matcher_cache.get(key)
        if cached is not None:
            return cached

        base, attr, negated = self._split_category_expr(key)
        entries = self._categories.get(base)
        if entries is None:
            return None

        full_set: set[str] = set()
        suffix_set: set[str] = set()
        keywords: list[str] = []
        regexes: list[tuple[re.Pattern[str], str]] = []

        for dtype, val, attrs in entries:
            if attr is not None:
                has_attr = attr in attrs
                if negated and has_attr:
                    continue
                if not negated and not has_attr:
                    continue
            low = val.lower()
            if dtype == DOMAIN_FULL:
                full_set.add(low)
            elif dtype == DOMAIN_ROOT:
                suffix_set.add(low)
            elif dtype == DOMAIN_PLAIN:
                keywords.append(low)
            elif dtype == DOMAIN_REGEX:
                try:
                    regexes.append((re.compile(val, re.IGNORECASE), val))
                except re.error:
                    pass

        matcher = _CategoryMatcher(
            full_set=frozenset(full_set),
            suffix_set=frozenset(suffix_set),
            keywords=tuple(keywords),
            regexes=tuple(regexes),
        )
        self._matcher_cache[key] = matcher
        return matcher

    def match_category(self, category_expr: str, host: str) -> tuple[bool, str]:
        """Check whether normalized host matches a geosite category (with @attr support)."""
        matcher = self._get_category_matcher(category_expr)
        if matcher is None:
            return False, ""
        h = host.strip().lower().rstrip(".")
        if h in matcher.full_set:
            return True, f"full: {h}"
        for suf in _host_suffix_chain(h):
            if suf in matcher.suffix_set:
                return True, f"suffix: {suf}"
        for kw in matcher.keywords:
            if kw in h:
                return True, f"keyword: {kw}"
        for rx, raw in matcher.regexes:
            if rx.search(h):
                return True, f"regex: {raw}"
        return False, ""

    # -----------------------------------------------------------------------
    # Surge Catalog Pairing
    # -----------------------------------------------------------------------

    def pair_surge_list(self, category: str) -> dict[str, Any]:
        cat = category.strip().lower()
        if cat == "category-ai-!cn":
            return {
                "surge_list": ", ".join(SURGE_AI_CATEGORIES),
                "surge_builtin": True,
                "needs_explicit_surge": False,
            }
        mapped = SURGE_CATEGORY_MAP.get(cat)
        if mapped:
            return {
                "surge_list": mapped,
                "surge_builtin": True,
                "needs_explicit_surge": False,
            }

        # Check explicit alias map (prefer verified catalog spelling if catalog loaded)
        alias = SURGE_ALIASES.get(cat)
        if alias:
            if not self._surge_names or alias.lower() in self._surge_lower_map:
                resolved = self._surge_lower_map.get(alias.lower(), alias)
                return {
                    "surge_list": resolved,
                    "surge_builtin": False,
                    "needs_explicit_surge": True,
                }

        # Direct catalog match (case-insensitive or punctuation-normalized)
        hit = self._surge_lower_map.get(cat) or self._surge_norm_map.get(_norm_key(cat))
        if hit:
            return {
                "surge_list": hit,
                "surge_builtin": False,
                "needs_explicit_surge": True,
            }

        # Strip common prefixes like 'category-'
        if cat.startswith("category-"):
            short = cat[len("category-") :]
            hit2 = self._surge_lower_map.get(short) or self._surge_norm_map.get(_norm_key(short))
            if hit2:
                return {
                    "surge_list": hit2,
                    "surge_builtin": False,
                    "needs_explicit_surge": True,
                }

        return {
            "surge_list": None,
            "surge_builtin": False,
            "needs_explicit_surge": False,
        }

    def _policy_geosite_map(self, policy: dict[str, Any] | None) -> dict[str, int]:
        if not policy:
            return {}
        out: dict[str, int] = {}
        for idx, r in enumerate(policy.get("routes") or []):
            if isinstance(r, dict) and r.get("geosite"):
                out.setdefault(str(r["geosite"]).strip().lower(), idx)
        return out

    def _is_broad(self, cat: str) -> bool:
        return cat in BROAD_CATEGORIES or self._category_counts.get(cat, 0) > BROAD_DOMAIN_THRESHOLD

    # -----------------------------------------------------------------------
    # Reverse Domain Lookup (sub-10ms)
    # -----------------------------------------------------------------------

    def lookup_domain(self, raw_domain: str, policy: dict[str, Any] | None = None) -> dict[str, list[dict[str, Any]]]:
        host = normalize_domain_input(raw_domain)
        if not host or not self.is_geosite_ready:
            return {"specific": [], "broad": []}

        # cat -> (rank, match_type, matched_value, attrs_set)
        hits: dict[str, tuple[int, str, str, set[str]]] = {}

        def _record(cat: str, rank: int, mtype: str, val: str, attrs: tuple[str, ...]) -> None:
            cur = hits.get(cat)
            if cur is None:
                hits[cat] = (rank, mtype, val, set(attrs))
            else:
                cur[3].update(attrs)
                if rank < cur[0]:
                    hits[cat] = (rank, mtype, val, cur[3])

        # 1. Exact full domain match
        for cat, attrs in self._full_index.get(host, ()):
            _record(cat, 0, "full", host, attrs)

        # 2. Suffix walk (most specific suffix first)
        for suf in _host_suffix_chain(host):
            for cat, attrs in self._suffix_index.get(suf, ()):
                _record(cat, 1, "suffix", suf, attrs)

        # 3. Keyword scan
        for kw, cat, attrs in self._keyword_entries:
            if kw in host:
                _record(cat, 2, "keyword", kw, attrs)

        # 4. Regex scan
        for rx, raw_val, cat, attrs in self._regex_entries:
            if rx.search(host):
                _record(cat, 3, "regex", raw_val, attrs)

        in_policy_map = self._policy_geosite_map(policy)
        specific: list[dict[str, Any]] = []
        broad: list[dict[str, Any]] = []

        for cat, (rank, mtype, val, attrs_set) in hits.items():
            count = self._category_counts.get(cat, 0)
            is_broad = self._is_broad(cat)
            surge_info = self.pair_surge_list(cat)
            route_idx = in_policy_map.get(cat)
            # Also check if policy references cat@attr that matched!
            matched_policy_expr = cat
            if route_idx is None:
                for p_expr, p_idx in in_policy_map.items():
                    if p_expr.startswith(cat + "@"):
                        ok_sub, _ = self.match_category(p_expr, host)
                        if ok_sub:
                            route_idx = p_idx
                            matched_policy_expr = p_expr
                            break

            item = {
                "category": cat,
                "domain_count": count,
                "broad": is_broad,
                "match_type": mtype,
                "matched_value": val,
                "attrs": sorted(attrs_set),
                "in_policy": route_idx is not None,
                "route_index": route_idx,
                "policy_expr": matched_policy_expr if route_idx is not None else None,
                **surge_info,
                "_sort": (0 if rank <= 1 else 1, count, cat),
            }
            if is_broad:
                broad.append(item)
            else:
                specific.append(item)

        specific.sort(key=lambda x: x["_sort"])
        broad.sort(key=lambda x: (x["domain_count"], x["category"]))
        for item in specific:
            del item["_sort"]
        for item in broad:
            del item["_sort"]

        return {"specific": specific, "broad": broad}

    # -----------------------------------------------------------------------
    # Fuzzy Search & Category Preview
    # -----------------------------------------------------------------------

    def search(self, query: str, limit: int = 25, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        q_raw = query.strip()
        q = q_raw.lower()
        q_norm = _norm_key(q_raw)
        in_policy_map = self._policy_geosite_map(policy)

        by_name: list[dict[str, Any]] = []
        if q:
            scored: list[tuple[tuple[int, int, int, str], str]] = []
            for cat in self._categories:
                c_norm = _norm_key(cat)
                rank: int | None = None
                if cat == q or c_norm == q_norm:
                    rank = 0
                elif cat.startswith(q):
                    rank = 1
                elif q_norm and c_norm.startswith(q_norm):
                    rank = 2
                elif q in cat or (q_norm and q_norm in c_norm):
                    rank = 3
                else:
                    # Also match against paired Surge name (e.g. searching "BiliBili" or "Gemini")
                    surge_name = self.pair_surge_list(cat).get("surge_list") or ""
                    if surge_name and (q in surge_name.lower() or (q_norm and q_norm in _norm_key(surge_name))):
                        rank = 4
                if rank is not None:
                    is_broad = 1 if self._is_broad(cat) else 0
                    scored.append(((rank, is_broad, len(cat), cat), cat))
            scored.sort(key=lambda x: x[0])
            for _, cat in scored[:limit]:
                surge_info = self.pair_surge_list(cat)
                route_idx = in_policy_map.get(cat)
                by_name.append({
                    "category": cat,
                    "domain_count": self._category_counts.get(cat, 0),
                    "broad": self._is_broad(cat),
                    "in_policy": route_idx is not None,
                    "route_index": route_idx,
                    **surge_info,
                })

        # If query looks like a domain or URL, also run reverse content lookup!
        looks_like_domain = ("://" in q_raw) or ("." in q_raw and not q_raw.startswith(".") and not q_raw.endswith("."))
        by_content: dict[str, list[dict[str, Any]]] = {"specific": [], "broad": []}
        normalized_domain = ""
        if looks_like_domain:
            normalized_domain = normalize_domain_input(q_raw)
            if normalized_domain:
                res = self.lookup_domain(normalized_domain, policy=policy)
                by_content = {
                    "specific": res["specific"][:limit],
                    "broad": res["broad"][:limit],
                }

        return {
            "query": q_raw,
            "normalized_domain": normalized_domain,
            "by_name": by_name,
            "by_content": by_content,
            "index_ready": self.is_geosite_ready,
        }

    def preview_category(
        self,
        category_expr: str,
        q: str = "",
        limit: int = 50,
        policy: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        base, attr, negated = self._split_category_expr(category_expr)
        entries = self._categories.get(base)
        if entries is None:
            return None

        qf = q.strip().lower()
        breakdown = {"full": 0, "suffix": 0, "keyword": 0, "regex": 0}
        matched_items: list[dict[str, Any]] = []
        total_filtered = 0
        total_in_expr = 0

        for dtype, val, attrs in entries:
            if attr is not None:
                has_attr = attr in attrs
                if negated and has_attr:
                    continue
                if not negated and not has_attr:
                    continue
            total_in_expr += 1
            tname = TYPE_LABELS.get(dtype, "unknown")
            if tname in breakdown:
                breakdown[tname] += 1
            if qf and qf not in val.lower():
                continue
            total_filtered += 1
            if len(matched_items) < limit:
                matched_items.append({
                    "type": tname,
                    "value": val,
                    "attrs": list(attrs),
                })

        in_policy_map = self._policy_geosite_map(policy)
        expr_low = category_expr.strip().lower()
        route_idx = in_policy_map.get(expr_low)
        if route_idx is None:
            route_idx = in_policy_map.get(base)

        return {
            "category": expr_low,
            "base_category": base,
            "domain_count": total_in_expr,
            "filtered_count": total_filtered,
            "broad": self._is_broad(base),
            "breakdown": breakdown,
            "domains": matched_items,
            "in_policy": route_idx is not None,
            "route_index": route_idx,
            **self.pair_surge_list(expr_low),
        }

    # -----------------------------------------------------------------------
    # On-demand Surge .list Verification
    # -----------------------------------------------------------------------

    async def verify_surge_list(self, surge_list: str, domain: str | None = None) -> dict[str, Any]:
        name = surge_list.strip()
        if not name:
            raise ValueError("surge_list 不能为空")
        raw_url = f"{B7}/{name}/{name}.list"
        now = time.time()

        cached = self._surge_list_cache.get(name)
        text: str | None = None
        status_code = 200
        used_url = raw_url

        if cached and (now - cached[0]) < SURGE_LIST_CACHE_TTL_SECONDS:
            text = cached[1]["text"]
            status_code = cached[1]["status"]
            used_url = cached[1]["url"]
        else:
            async with httpx.AsyncClient(follow_redirects=True, timeout=15.0) as client:
                for u in (raw_url, f"{GH_PROXY_PREFIX}{raw_url}"):
                    try:
                        resp = await client.get(u, headers={"User-Agent": "Policy-Panel-RulesetIndex/1.0"})
                        status_code = resp.status_code
                        used_url = u
                        if resp.status_code == 200:
                            text = resp.text
                            break
                        if resp.status_code == 404:
                            text = None
                            break
                    except Exception:
                        status_code = 0
            if text is not None:
                self._surge_list_cache[name] = (now, {"text": text, "status": status_code, "url": used_url})

        if text is None:
            return {
                "surge_list": name,
                "exists": False,
                "status": status_code,
                "url": raw_url,
                "rule_count": 0,
                "domain": normalize_domain_input(domain) if domain else None,
                "domain_matched": False,
                "matched_line": None,
                "sample_rules": [],
            }

        host = normalize_domain_input(domain) if domain else ""
        rule_count = 0
        domain_matched = False
        matched_line: str | None = None
        sample_rules: list[str] = []

        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            rule_count += 1
            if len(sample_rules) < 20:
                sample_rules.append(s)
            if host and not domain_matched:
                parts = [p.strip() for p in s.split(",")]
                if len(parts) >= 2:
                    rtype = parts[0].upper()
                    rval = parts[1].lower().strip(".")
                    if rtype == "DOMAIN" and host == rval:
                        domain_matched = True
                        matched_line = s
                    elif rtype == "DOMAIN-SUFFIX" and (host == rval or host.endswith("." + rval)):
                        domain_matched = True
                        matched_line = s
                    elif rtype == "DOMAIN-KEYWORD" and rval and rval in host:
                        domain_matched = True
                        matched_line = s

        return {
            "surge_list": name,
            "exists": True,
            "status": status_code,
            "url": raw_url,
            "rule_count": rule_count,
            "domain": host or None,
            "domain_matched": domain_matched if host else None,
            "matched_line": matched_line,
            "sample_rules": sample_rules,
        }
