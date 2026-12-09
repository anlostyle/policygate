"""Traffic analytics collector, SQLite WAL time-series store, container attribution, and query engine.

Architecture:
- Subscribes to gateway (sing-box / Mihomo) Clash API WebSocket `/connections` with automatic reconnect.
- Performs exact per-connection delta accounting (preventing double-counting on restarts).
- Attributes Docker host connections via dual-host `conn-agent` HTTP `/resolve` (plus `/containers` for direct macvlan/br0 IPs).
- Buffers deltas in memory and batch-flushes to SQLite WAL (`DATA_DIR/traffic_stats.db`) every 30s and on shutdown.
- Retains 5-minute buckets for 7 days (`traffic_5m`) and hourly multi-dimensional aggregates for 90 days (`traffic_hourly`).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import websockets

from .device_registry import DeviceRegistry
from .routers.runtime import _clash_headers, _get_clash_secret, _http_to_ws_url, _ws_connect_kwargs
from .ruleset_index import RulesetIndex
from .store import PolicyStore
from .vps_monitor import VPSMonitorService

logger = logging.getLogger("policy-panel.traffic")

FLUSH_INTERVAL_SEC = 30.0
PROCESS_MIN_INTERVAL_SEC = 2.0
RETENTION_5M_SEC = 7 * 86400
RETENTION_HOURLY_SEC = 90 * 86400
PRUNE_INTERVAL_SEC = 6 * 3600
CONTAINER_SYNC_INTERVAL_SEC = 60.0

DIRECT_OUTBOUNDS = {"DIRECT", "REJECT", "BLOCK", "DNS", "DNS-OUT"}

TWO_PART_TLDS = frozenset({
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.hk", "org.hk", "edu.hk",
    "com.tw", "org.tw", "edu.tw", "net.tw",
    "com.au", "net.au", "org.au", "edu.au",
    "com.sg", "org.sg", "co.kr", "or.kr",
    "com.br", "co.nz", "co.in", "com.my", "com.mx",
    "co.id", "com.tr", "com.vn", "com.ph", "co.th",
})


def is_ip_address(value: str) -> bool:
    s = (value or "").strip()
    if not s:
        return False
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def extract_domain_root(host: str | None, dest_ip: str | None = None) -> tuple[str, str]:
    """Return (domain_root, sample_host) handling bare IPs and common 2-part TLDs."""
    raw = str(host or "").strip().lower().rstrip(".")
    if not raw:
        ip = str(dest_ip or "").strip()
        return (ip or "unknown", ip or "unknown")
    if is_ip_address(raw):
        clean_ip = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
        return (clean_ip, clean_ip)

    parts = [p for p in raw.split(".") if p]
    if len(parts) <= 2:
        return (raw, raw)

    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in TWO_PART_TLDS and len(parts) >= 3:
        return (".".join(parts[-3:]), raw)
    return (".".join(parts[-2:]), raw)


def _is_direct_outbound(outbound: str) -> bool:
    s = (outbound or "").strip()
    u = s.upper()
    if not u or u in DIRECT_OUTBOUNDS:
        return True
    if "DIRECT" in u or "REJECT" in u or "直连" in s or "拦截" in s or "屏蔽" in s:
        return True
    return False


def extract_scene_and_outbound(chains: list[str] | None) -> tuple[str, str, int]:
    """Extract (scene, outbound, is_proxy) from sing-box/Clash connection chains.

    sing-box `chains` are ordered inner-to-outer: [leaf_outbound, ..., topmost_scene].
    """
    cleaned = [str(c).strip() for c in (chains or []) if str(c or "").strip()]
    if not cleaned:
        return ("DIRECT", "DIRECT", 0)
    outbound = cleaned[0]
    scene = cleaned[-1]
    is_proxy = 0 if _is_direct_outbound(outbound) else 1
    return (scene, outbound, is_proxy)


def normalize_rule_label(rule: str | None, rule_payload: str | None = None) -> str:
    r = str(rule or "").strip()
    p = str(rule_payload or "").strip()
    if not r:
        return "final"
    if p and p not in r:
        return f"{r}:{p}"
    return r


def is_leak_entry(rule: str | None, scene: str | None) -> bool:
    r = str(rule or "").strip().lower()
    s = str(scene or "").strip()
    return r in {"", "final", "match"} or r.startswith("final") or ("漏网之鱼" in s)


def build_client_key(source_ip: str, container_host: str = "", container_name: str = "") -> str:
    if container_host and container_name:
        return f"container:{container_host}:{container_name}"
    return f"ip:{source_ip or 'unknown'}"


def _parse_iso_ts(val: str | None) -> float | None:
    if not val:
        return None
    s = str(val).strip()
    if not s:
        return None
    try:
        # Python 3.12 fromisoformat handles Z and nanosecond precision cleanly (truncate >6 frac digits if needed)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        if "." in s:
            head, tail = s.split(".", 1)
            tz_idx = max(tail.find("+"), tail.find("-"))
            if tz_idx != -1:
                frac, tz = tail[:tz_idx], tail[tz_idx:]
                s = f"{head}.{frac[:6]}{tz}"
            else:
                s = f"{head}.{tail[:6]}"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


@dataclass
class _TrackedConn:
    conn_id: str
    last_up: int
    last_down: int
    source_ip: str
    container_host: str
    container_name: str
    container_mode: str
    client_key: str
    domain_root: str
    sample_host: str
    rule: str
    scene: str
    outbound: str
    is_proxy: int
    last_seen_ts: float


class TrafficStore:
    """SQLite WAL time-series store for 5-minute and hourly traffic analytics."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA temp_store=MEMORY;")
            cur.execute("PRAGMA busy_timeout=10000;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS traffic_5m (
                    bucket_ts INTEGER NOT NULL,
                    outbound TEXT NOT NULL,
                    is_proxy INTEGER NOT NULL,
                    upload_bytes INTEGER NOT NULL DEFAULT 0,
                    download_bytes INTEGER NOT NULL DEFAULT 0,
                    conn_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (bucket_ts, outbound)
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_5m_ts ON traffic_5m(bucket_ts);

                CREATE TABLE IF NOT EXISTS traffic_hourly (
                    hour_ts INTEGER NOT NULL,
                    client_key TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    container_host TEXT NOT NULL DEFAULT '',
                    container_name TEXT NOT NULL DEFAULT '',
                    domain_root TEXT NOT NULL,
                    sample_host TEXT NOT NULL DEFAULT '',
                    rule TEXT NOT NULL,
                    scene TEXT NOT NULL,
                    outbound TEXT NOT NULL,
                    is_proxy INTEGER NOT NULL,
                    upload_bytes INTEGER NOT NULL DEFAULT 0,
                    download_bytes INTEGER NOT NULL DEFAULT 0,
                    conn_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (hour_ts, client_key, domain_root, rule, scene, outbound)
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_hourly_ts ON traffic_hourly(hour_ts);
                CREATE INDEX IF NOT EXISTS idx_traffic_hourly_outbound ON traffic_hourly(outbound, hour_ts);
                CREATE INDEX IF NOT EXISTS idx_traffic_hourly_client ON traffic_hourly(client_key, hour_ts);
                CREATE INDEX IF NOT EXISTS idx_traffic_hourly_rule ON traffic_hourly(rule, hour_ts);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def flush_deltas(
        self,
        rows_5m: list[tuple[int, str, int, int, int, int]],
        rows_hourly: list[tuple[int, str, str, str, str, str, str, str, str, str, int, int, int, int]],
    ) -> None:
        if not rows_5m and not rows_hourly:
            return
        with self._lock:
            cur = self._conn.cursor()
            if rows_5m:
                cur.executemany(
                    """
                    INSERT INTO traffic_5m (bucket_ts, outbound, is_proxy, upload_bytes, download_bytes, conn_count)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(bucket_ts, outbound) DO UPDATE SET
                        upload_bytes = upload_bytes + excluded.upload_bytes,
                        download_bytes = download_bytes + excluded.download_bytes,
                        conn_count = conn_count + excluded.conn_count
                    """,
                    rows_5m,
                )
            if rows_hourly:
                cur.executemany(
                    """
                    INSERT INTO traffic_hourly (
                        hour_ts, client_key, source_ip, container_host, container_name,
                        domain_root, sample_host, rule, scene, outbound, is_proxy,
                        upload_bytes, download_bytes, conn_count
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(hour_ts, client_key, domain_root, rule, scene, outbound) DO UPDATE SET
                        sample_host = CASE
                            WHEN traffic_hourly.sample_host = '' THEN excluded.sample_host
                            ELSE traffic_hourly.sample_host
                        END,
                        container_host = CASE
                            WHEN traffic_hourly.container_host = '' THEN excluded.container_host
                            ELSE traffic_hourly.container_host
                        END,
                        container_name = CASE
                            WHEN traffic_hourly.container_name = '' THEN excluded.container_name
                            ELSE traffic_hourly.container_name
                        END,
                        upload_bytes = upload_bytes + excluded.upload_bytes,
                        download_bytes = download_bytes + excluded.download_bytes,
                        conn_count = conn_count + excluded.conn_count
                    """,
                    rows_hourly,
                )
            self._conn.commit()

    def prune_expired(self, now_ts: float | None = None) -> tuple[int, int]:
        now = time.time() if now_ts is None else float(now_ts)
        cutoff_5m = int(now) - RETENTION_5M_SEC
        cutoff_hourly = int(now) - RETENTION_HOURLY_SEC
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM traffic_5m WHERE bucket_ts < ?", (cutoff_5m,))
            del_5m = cur.rowcount
            cur.execute("DELETE FROM traffic_hourly WHERE hour_ts < ?", (cutoff_hourly,))
            del_hr = cur.rowcount
            self._conn.commit()
        return del_5m, del_hr

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def get_db_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.is_file():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
        return total

    def get_observed_ips(self, limit: int = 500) -> set[str]:
        rows = self.query_all(
            "SELECT DISTINCT source_ip FROM traffic_hourly WHERE source_ip != '' LIMIT ?",
            (limit,),
        )
        return {str(r["source_ip"]) for r in rows if r.get("source_ip")}


class TrafficCollector:
    """Background traffic collector + query analytics service."""

    def __init__(
        self,
        data_dir: Path,
        momo_api_url: str,
        store: PolicyStore,
        device_registry: DeviceRegistry,
        conn_agents: dict[str, str] | None = None,
        enabled: bool = True,
        runtime_settings: Any = None,
    ) -> None:
        self.data_dir = Path(data_dir).resolve()
        self.runtime_settings = runtime_settings
        self._momo_api_url = momo_api_url.rstrip("/")
        self.store = store
        self.device_registry = device_registry
        self._conn_agents: dict[str, str] = {
            ip.strip(): url.strip().rstrip("/") for ip, url in (conn_agents or {}).items() if ip and url
        }
        self.enabled = enabled
        self._active_ws: Any = None

        self.db = TrafficStore(self.data_dir / "traffic_stats.db")

        self._started_ts: float = time.time()
        self._active_conns: dict[str, _TrackedConn] = {}
        # Direct container IPs (e.g. macvlan/br0 IPs) fetched from conn-agent /containers
        # ip -> (host_label, container_name, mode)
        self._direct_container_ips: dict[str, tuple[str, str, str]] = {}

        # In-memory delta buffers flushed every 30s
        self._buf_lock = threading.Lock()
        self._buf_5m: dict[tuple[int, str], list[int]] = {}  # (bucket_ts, outbound) -> [is_proxy, up, down, conns]
        self._buf_hourly: dict[tuple[int, str, str, str, str, str], dict[str, Any]] = {}

        # Runtime telemetry
        self._ws_connected: bool = False
        self._last_event_at: str | None = None
        self._last_flush_at: str | None = None
        self._total_flushes: int = 0
        self._last_error: str | None = None
        self._last_prune_ts: float = 0.0
        self._last_container_sync_ts: float = 0.0

    @property
    def momo_api_url(self) -> str:
        if self.runtime_settings is not None:
            if self.runtime_settings.deployment_mode() == "client_only":
                return ""
            return self.runtime_settings.gateway_api_url()
        return self._momo_api_url

    @momo_api_url.setter
    def momo_api_url(self, value: str) -> None:
        self._momo_api_url = (value or "").strip().rstrip("/")

    @property
    def conn_agents(self) -> dict[str, str]:
        if self.runtime_settings is not None:
            return self.runtime_settings.conn_agents_dict()
        return self._conn_agents

    @conn_agents.setter
    def conn_agents(self, value: dict[str, str]) -> None:
        self._conn_agents = {ip.strip(): url.strip().rstrip("/") for ip, url in (value or {}).items() if ip and url}

    def trigger_reconnect(self) -> None:
        """Close active Clash WS connection (if any) so background collector picks up updated gateway settings immediately."""
        ws = self._active_ws
        if ws is not None:
            try:
                asyncio.get_running_loop().create_task(ws.close())
            except RuntimeError:
                pass

    def close(self) -> None:
        self.flush_to_db()
        self.db.close()

    # ---------------- conn-agent Communication ----------------

    async def sync_agent_containers(self) -> None:
        """Fetch /containers from each conn-agent to discover direct LAN container IPs (e.g. macvlan/br0)."""
        if not self.conn_agents:
            return
        new_direct: dict[str, tuple[str, str, str]] = {}
        agent_host_ips = set(self.conn_agents.keys())

        async with httpx.AsyncClient(timeout=2.5, trust_env=False) as client:
            async def _fetch(ip: str, url: str) -> None:
                try:
                    resp = await client.get(f"{url}/containers")
                    if resp.status_code != 200:
                        return
                    data = resp.json() or {}
                    host_label = str(data.get("host_label") or ip)
                    for c in data.get("containers") or []:
                        cname = str(c.get("name") or "").strip()
                        mode = str(c.get("network_mode") or "bridge")
                        if not cname:
                            continue
                        for cip in c.get("ips") or []:
                            cip_s = str(cip or "").strip()
                            if not cip_s or cip_s in agent_host_ips:
                                continue
                            # Skip standard Docker bridge subnets (those arrive NATed as host_ip)
                            try:
                                addr = ipaddress.ip_address(cip_s)
                                if addr.is_loopback or addr.is_link_local:
                                    continue
                                if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("172.16.0.0/12"):
                                    continue
                            except ValueError:
                                continue
                            new_direct[cip_s] = (host_label, cname, mode)
                except Exception as exc:
                    logger.debug("conn-agent /containers sync failed for %s: %s", ip, exc)

            await asyncio.gather(*(_fetch(ip, url) for ip, url in self.conn_agents.items()))

        if new_direct:
            self._direct_container_ips = new_direct
        self._last_container_sync_ts = time.monotonic()

    async def _resolve_via_agents(
        self,
        grouped_requests: dict[str, list[dict[str, Any]]],
    ) -> dict[str, dict[str, str]]:
        """Batch-resolve connections per conn-agent host IP."""
        if not grouped_requests:
            return {}
        resolved: dict[str, dict[str, str]] = {}

        async with httpx.AsyncClient(timeout=1.8, trust_env=False) as client:
            async def _call_one(agent_ip: str, items: list[dict[str, Any]]) -> None:
                url = self.conn_agents.get(agent_ip)
                if not url or not items:
                    return
                try:
                    resp = await client.post(f"{url}/resolve", json={"connections": items})
                    if resp.status_code == 200:
                        body = resp.json() or {}
                        res_map = body.get("results") or {}
                        if isinstance(res_map, dict):
                            for k, v in res_map.items():
                                if isinstance(v, dict) and v.get("container"):
                                    resolved[str(k)] = {
                                        "host": str(v.get("host") or agent_ip),
                                        "container": str(v.get("container") or ""),
                                        "mode": str(v.get("mode") or "bridge"),
                                    }
                except Exception as exc:
                    logger.debug("conn-agent /resolve failed for %s: %s", agent_ip, exc)

            await asyncio.gather(*(_call_one(ip, reqs) for ip, reqs in grouped_requests.items()))

        return resolved

    async def get_agents_health(self) -> list[dict[str, Any]]:
        """Query /health from all configured conn-agents concurrently."""
        if not self.conn_agents:
            return []

        async with httpx.AsyncClient(timeout=2.5, trust_env=False) as client:
            async def _probe(ip: str, url: str) -> dict[str, Any]:
                try:
                    resp = await client.get(f"{url}/health")
                    if resp.status_code == 200:
                        data = resp.json() or {}
                        return {
                            "ip": ip,
                            "url": url,
                            "online": True,
                            "host_label": str(data.get("host_label") or ip),
                            "host_ip": str(data.get("host_ip") or ip),
                            "containers_count": int(data.get("containers_count") or 0),
                            "bridge_ips_count": int(data.get("bridge_ips_count") or 0),
                            "mnt_ns_count": int(data.get("mnt_ns_count") or 0),
                            "bridge_cache_size": int(data.get("bridge_cache_size") or 0),
                            "host_cache_size": int(data.get("host_cache_size") or 0),
                            "ctnetlink_ok": bool(data.get("ctnetlink_ok")),
                            "ctnetlink_events": int(data.get("ctnetlink_events") or 0),
                            "conntrack_source": str(data.get("conntrack_source") or ""),
                            "error": None,
                        }
                    return {
                        "ip": ip,
                        "url": url,
                        "online": False,
                        "host_label": ip,
                        "host_ip": ip,
                        "containers_count": 0,
                        "bridge_ips_count": 0,
                        "mnt_ns_count": 0,
                        "bridge_cache_size": 0,
                        "host_cache_size": 0,
                        "ctnetlink_ok": False,
                        "ctnetlink_events": 0,
                        "conntrack_source": "",
                        "error": f"HTTP {resp.status_code}",
                    }
                except Exception as exc:
                    return {
                        "ip": ip,
                        "url": url,
                        "online": False,
                        "host_label": ip,
                        "host_ip": ip,
                        "containers_count": 0,
                        "bridge_ips_count": 0,
                        "mnt_ns_count": 0,
                        "bridge_cache_size": 0,
                        "host_cache_size": 0,
                        "ctnetlink_ok": False,
                        "ctnetlink_events": 0,
                        "conntrack_source": "",
                        "error": str(exc) or exc.__class__.__name__,
                    }

            return list(await asyncio.gather(*(_probe(ip, url) for ip, url in self.conn_agents.items())))

    # ---------------- Delta Accounting & Snapshot Processing ----------------

    def _accumulate_delta(
        self,
        now_ts: float,
        tracked: _TrackedConn,
        delta_up: int,
        delta_down: int,
        conn_inc: int,
    ) -> None:
        if delta_up <= 0 and delta_down <= 0 and conn_inc <= 0:
            return
        bucket_5m = (int(now_ts) // 300) * 300
        hour_ts = (int(now_ts) // 3600) * 3600

        with self._buf_lock:
            k5 = (bucket_5m, tracked.outbound)
            cur5 = self._buf_5m.get(k5)
            if cur5 is None:
                self._buf_5m[k5] = [tracked.is_proxy, delta_up, delta_down, conn_inc]
            else:
                cur5[1] += delta_up
                cur5[2] += delta_down
                cur5[3] += conn_inc

            kh = (hour_ts, tracked.client_key, tracked.domain_root, tracked.rule, tracked.scene, tracked.outbound)
            curh = self._buf_hourly.get(kh)
            if curh is None:
                self._buf_hourly[kh] = {
                    "source_ip": tracked.source_ip,
                    "container_host": tracked.container_host,
                    "container_name": tracked.container_name,
                    "sample_host": tracked.sample_host,
                    "is_proxy": tracked.is_proxy,
                    "upload_bytes": delta_up,
                    "download_bytes": delta_down,
                    "conn_count": conn_inc,
                }
            else:
                curh["upload_bytes"] += delta_up
                curh["download_bytes"] += delta_down
                curh["conn_count"] += conn_inc

    async def process_snapshot(
        self,
        snapshot: dict[str, Any],
        *,
        now_ts: float | None = None,
        skip_prestart_bytes: bool = True,
    ) -> int:
        """Process one Clash `/connections` snapshot with delta accounting and container attribution."""
        now = time.time() if now_ts is None else float(now_ts)
        conns = snapshot.get("connections") or []
        if not isinstance(conns, list):
            return 0

        # 1. Collect newly seen connections needing conn-agent resolution
        agent_reqs: dict[str, list[dict[str, Any]]] = {}
        new_items: list[tuple[str, dict[str, Any]]] = []
        seen_ids: set[str] = set()

        for c in conns:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "")
            if not cid:
                continue
            seen_ids.add(cid)
            if cid not in self._active_conns:
                new_items.append((cid, c))
                meta = c.get("metadata") or {}
                src_ip = str(meta.get("sourceIP") or "").strip()
                if src_ip in self.conn_agents and src_ip not in self._direct_container_ips:
                    try:
                        sport = int(meta.get("sourcePort") or 0)
                    except (ValueError, TypeError):
                        sport = 0
                    try:
                        dport = int(meta.get("destinationPort") or 0)
                    except (ValueError, TypeError):
                        dport = 0
                    if sport > 0:
                        agent_reqs.setdefault(src_ip, []).append({
                            "key": cid,
                            "proto": str(meta.get("network") or "tcp").lower(),
                            "src_ip": src_ip,
                            "src_port": sport,
                            "dst_ip": str(meta.get("destinationIP") or "").strip(),
                            "dst_port": dport,
                        })

        agent_results = await self._resolve_via_agents(agent_reqs) if agent_reqs else {}

        # 2. Register newly seen connections and compute deltas
        processed = 0
        for cid, c in new_items:
            meta = c.get("metadata") or {}
            src_ip = str(meta.get("sourceIP") or "").strip()
            cur_up = max(0, int(c.get("upload") or 0))
            cur_down = max(0, int(c.get("download") or 0))

            c_host = ""
            c_name = ""
            c_mode = ""
            if cid in agent_results:
                c_host = agent_results[cid]["host"]
                c_name = agent_results[cid]["container"]
                c_mode = agent_results[cid]["mode"]
            elif src_ip in self._direct_container_ips:
                c_host, c_name, c_mode = self._direct_container_ips[src_ip]

            client_key = build_client_key(src_ip, c_host, c_name)
            domain_root, sample_host = extract_domain_root(meta.get("host"), meta.get("destinationIP"))
            scene, outbound, is_proxy = extract_scene_and_outbound(c.get("chains"))
            rule = normalize_rule_label(c.get("rule"), c.get("rulePayload"))

            tracked = _TrackedConn(
                conn_id=cid,
                last_up=cur_up,
                last_down=cur_down,
                source_ip=src_ip,
                container_host=c_host,
                container_name=c_name,
                container_mode=c_mode,
                client_key=client_key,
                domain_root=domain_root,
                sample_host=sample_host,
                rule=rule,
                scene=scene,
                outbound=outbound,
                is_proxy=is_proxy,
                last_seen_ts=now,
            )
            self._active_conns[cid] = tracked

            # Avoid double-counting historical bytes from connections that started before collector startup
            start_ts = _parse_iso_ts(c.get("start"))
            pre_started = bool(skip_prestart_bytes and start_ts is not None and start_ts < (self._started_ts - 5.0))
            if not pre_started:
                self._accumulate_delta(now, tracked, cur_up, cur_down, 1)
            processed += 1

        # 3. Delta-account existing active connections
        new_id_set = {cid for cid, _ in new_items}
        for c in conns:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id") or "")
            if not cid or cid in new_id_set:
                continue
            tracked = self._active_conns.get(cid)
            if tracked is None:
                continue
            cur_up = max(0, int(c.get("upload") or 0))
            cur_down = max(0, int(c.get("download") or 0))
            delta_up = max(0, cur_up - tracked.last_up)
            delta_down = max(0, cur_down - tracked.last_down)
            tracked.last_up = cur_up
            tracked.last_down = cur_down
            tracked.last_seen_ts = now
            if delta_up > 0 or delta_down > 0:
                self._accumulate_delta(now, tracked, delta_up, delta_down, 0)
            processed += 1

        # 4. Evict closed connections from active map
        closed_ids = [cid for cid in self._active_conns if cid not in seen_ids]
        for cid in closed_ids:
            del self._active_conns[cid]

        self._last_event_at = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        return processed

    def flush_to_db(self, *, now_ts: float | None = None) -> int:
        """Flush buffered deltas to SQLite WAL in a single transaction."""
        with self._buf_lock:
            buf_5m = self._buf_5m
            buf_hourly = self._buf_hourly
            self._buf_5m = {}
            self._buf_hourly = {}

        rows_5m = [
            (bucket_ts, outbound, vals[0], vals[1], vals[2], vals[3])
            for (bucket_ts, outbound), vals in buf_5m.items()
        ]
        rows_hourly = [
            (
                hour_ts,
                client_key,
                vals["source_ip"],
                vals["container_host"],
                vals["container_name"],
                domain_root,
                vals["sample_host"],
                rule,
                scene,
                outbound,
                vals["is_proxy"],
                vals["upload_bytes"],
                vals["download_bytes"],
                vals["conn_count"],
            )
            for (hour_ts, client_key, domain_root, rule, scene, outbound), vals in buf_hourly.items()
        ]

        if rows_5m or rows_hourly:
            self.db.flush_deltas(rows_5m, rows_hourly)
            self._total_flushes += 1
            self._last_flush_at = datetime.now(timezone.utc).isoformat()

        # Periodic retention pruning
        now_m = time.monotonic()
        if (now_m - self._last_prune_ts) >= PRUNE_INTERVAL_SEC:
            self.db.prune_expired(now_ts=now_ts)
            self._last_prune_ts = now_m

        return len(rows_hourly)

    # ---------------- Background Loops ----------------

    async def run_forever(self) -> None:
        """Subscribe to momo `/connections` WebSocket and flush periodically until cancelled."""
        if not self.enabled:
            return

        async def _flush_loop() -> None:
            while True:
                await asyncio.sleep(FLUSH_INTERVAL_SEC)
                try:
                    await asyncio.to_thread(self.flush_to_db)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning("Traffic DB flush failed: %s", exc)
                    self._last_error = f"flush: {exc}"

        async def _container_sync_loop() -> None:
            while True:
                try:
                    await self.sync_agent_containers()
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.debug("Agent container sync error: %s", exc)
                await asyncio.sleep(CONTAINER_SYNC_INTERVAL_SEC)

        flush_task = asyncio.create_task(_flush_loop())
        csync_task = asyncio.create_task(_container_sync_loop())

        backoff = 2.0
        try:
            while True:
                api_url = self.momo_api_url
                if not api_url:
                    self._ws_connected = False
                    self._last_error = None
                    await asyncio.sleep(3.0)
                    continue
                secret = (
                    self.runtime_settings.gateway_api_secret()
                    if self.runtime_settings is not None
                    else _get_clash_secret(self.store)
                )
                headers = _clash_headers(secret)
                ws_url = _http_to_ws_url(api_url, "connections")
                kwargs = _ws_connect_kwargs(headers)
                try:
                    async with websockets.connect(ws_url, **kwargs) as ws:
                        self._active_ws = ws
                        self._ws_connected = True
                        self._last_error = None
                        backoff = 2.0
                        last_proc = 0.0
                        try:
                            async for msg in ws:
                                now_m = time.monotonic()
                                if last_proc and (now_m - last_proc) < PROCESS_MIN_INTERVAL_SEC:
                                    continue
                                last_proc = now_m
                                try:
                                    data = json.loads(msg if isinstance(msg, str) else msg.decode("utf-8"))
                                    if isinstance(data, dict):
                                        await self.process_snapshot(data)
                                except Exception as exc:
                                    logger.debug("Failed to process traffic WS frame: %s", exc)
                        finally:
                            self._active_ws = None
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._ws_connected = False
                    self._last_error = str(exc) or exc.__class__.__name__
                    logger.debug("Traffic WS disconnected (%s), reconnecting in %.0fs", self._last_error, backoff)
                    await asyncio.sleep(backoff)
                    backoff = min(15.0, backoff * 1.8)
        finally:
            self._ws_connected = False
            flush_task.cancel()
            csync_task.cancel()
            await asyncio.gather(flush_task, csync_task, return_exceptions=True)
            try:
                self.flush_to_db()
            except Exception:
                pass

    def get_collector_status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "connected": self._ws_connected,
            "active_connections": len(self._active_conns),
            "last_event_at": self._last_event_at,
            "last_flush_at": self._last_flush_at,
            "total_flushes": self._total_flushes,
            "db_size_bytes": self.db.get_db_size_bytes(),
            "agents_configured": len(self.conn_agents),
            "last_error": self._last_error,
        }

    # ---------------- Live Connections Enrichment ----------------

    async def enrich_live_connections(self, connections: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        """Enrich live Connections.tsx rows with container labels and UniFi/manual/WG device names."""
        wg_map = self.device_registry.get_wireguard_devices()
        results: dict[str, dict[str, Any]] = {}
        agent_reqs: dict[str, list[dict[str, Any]]] = {}
        pending_meta: dict[str, dict[str, Any]] = {}

        for item in connections:
            cid = str(item.get("id") or "")
            if not cid:
                continue
            src_ip = str(item.get("sourceIP") or "").strip()
            dev = self.device_registry.resolve_ip(src_ip, wg_map=wg_map)

            c_host = ""
            c_name = ""
            c_mode = ""

            tracked = self._active_conns.get(cid)
            if tracked and tracked.container_name:
                c_host = tracked.container_host
                c_name = tracked.container_name
                c_mode = tracked.container_mode
            elif src_ip in self._direct_container_ips:
                c_host, c_name, c_mode = self._direct_container_ips[src_ip]
            elif src_ip in self.conn_agents:
                try:
                    sport = int(item.get("sourcePort") or 0)
                except (ValueError, TypeError):
                    sport = 0
                try:
                    dport = int(item.get("destinationPort") or 0)
                except (ValueError, TypeError):
                    dport = 0
                if sport > 0:
                    agent_reqs.setdefault(src_ip, []).append({
                        "key": cid,
                        "proto": str(item.get("network") or "tcp").lower(),
                        "src_ip": src_ip,
                        "src_port": sport,
                        "dst_ip": str(item.get("destinationIP") or "").strip(),
                        "dst_port": dport,
                    })
                    pending_meta[cid] = {"src_ip": src_ip, "dev": dev}

            display_label = f"{c_host} · {c_name}" if (c_host and c_name) else dev["display_name"]
            results[cid] = {
                "source_ip": src_ip,
                "device_name": dev["display_name"],
                "device_source": dev["source"],
                "container_host": c_host,
                "container_name": c_name,
                "container_mode": c_mode,
                "display_label": display_label,
            }

        if agent_reqs:
            resolved = await self._resolve_via_agents(agent_reqs)
            for cid, cinfo in resolved.items():
                if cid in results:
                    results[cid]["container_host"] = cinfo["host"]
                    results[cid]["container_name"] = cinfo["container"]
                    results[cid]["container_mode"] = cinfo["mode"]
                    results[cid]["display_label"] = f"{cinfo['host']} · {cinfo['container']}"
                # Also backfill active connection tracker if present
                tr = self._active_conns.get(cid)
                if tr and not tr.container_name:
                    tr.container_host = cinfo["host"]
                    tr.container_name = cinfo["container"]
                    tr.container_mode = cinfo["mode"]
                    tr.client_key = build_client_key(tr.source_ip, cinfo["host"], cinfo["container"])

        return results

    # ---------------- Node Metadata & Generic Filter Helpers ----------------

    def _build_node_classification(
        self,
        vps_monitor: VPSMonitorService,
    ) -> tuple[set[str], dict[str, dict[str, Any]], list[str]]:
        """Derive metered nodes from enabled VPS monitors and tier/tags from nodes.json (zero hardcoding)."""
        metered_nodes: set[str] = set()
        for m in vps_monitor.list_monitors():
            if m.get("enabled") and str(m.get("node_name") or "").strip():
                metered_nodes.add(str(m["node_name"]).strip())

        node_meta: dict[str, dict[str, Any]] = {}
        all_tags: set[str] = set()
        for n in self.store.load_all_node_records():
            ob = n.get("outbound") or {}
            tag_name = str(ob.get("tag") or "").strip()
            if not tag_name:
                continue
            tier = str(n.get("tier") or "standard").strip().lower()
            if tier not in {"standard", "premium", "bulk"}:
                tier = "standard"
            tags = [str(t).strip() for t in (n.get("tags") or []) if str(t).strip()]
            all_tags.update(tags)
            node_meta[tag_name] = {
                "tier": tier,
                "tags": tags,
                "enabled": bool(n.get("enabled", True)),
                "source": str(n.get("source") or "manual"),
            }

        return metered_nodes, node_meta, sorted(all_tags)

    def _build_where_clause(
        self,
        *,
        ts_col: str,
        start_ts: int,
        scope: str,
        metered_nodes: set[str],
        node_meta: dict[str, dict[str, Any]],
        tier: str = "",
        tag: str = "",
        outbound: str = "",
        client_key: str = "",
        scene: str = "",
        include_hourly_dims: bool = True,
    ) -> tuple[str, list[Any], bool]:
        """Build parameterized SQL WHERE clause. Returns (where_sql, params, impossible_empty)."""
        clauses = [f"{ts_col} >= ?"]
        params: list[Any] = [start_ts]

        if scope == "proxy":
            clauses.append("is_proxy = 1")
        elif scope == "direct":
            clauses.append("is_proxy = 0")
        elif scope == "metered":
            if not metered_nodes:
                return ("1 = 0", [], True)
            ph = ",".join("?" for _ in metered_nodes)
            clauses.append(f"outbound IN ({ph})")
            params.extend(sorted(metered_nodes))

        if tier:
            matching = sorted(name for name, meta in node_meta.items() if meta["tier"] == tier.lower())
            if not matching:
                return ("1 = 0", [], True)
            ph = ",".join("?" for _ in matching)
            clauses.append(f"outbound IN ({ph})")
            params.extend(matching)

        if tag:
            matching = sorted(name for name, meta in node_meta.items() if tag in meta["tags"])
            if not matching:
                return ("1 = 0", [], True)
            ph = ",".join("?" for _ in matching)
            clauses.append(f"outbound IN ({ph})")
            params.extend(matching)

        if outbound:
            clauses.append("outbound = ?")
            params.append(outbound)

        if include_hourly_dims:
            if client_key:
                clauses.append("client_key = ?")
                params.append(client_key)
            if scene:
                clauses.append("scene = ?")
                params.append(scene)

        return (" AND ".join(clauses), params, False)

    # ---------------- Analytics Queries ----------------

    def query_summary(
        self,
        vps_monitor: VPSMonitorService,
        *,
        range_key: str = "24h",
        scope: str = "all",
        tier: str = "",
        tag: str = "",
        outbound: str = "",
        client_key: str = "",
        scene: str = "",
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        now = time.time() if now_ts is None else float(now_ts)
        range_sec_map = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
        window_sec = range_sec_map.get(range_key, 86400)
        start_ts = int(now) - window_sec
        start_hour_ts = (start_ts // 3600) * 3600

        metered_nodes, node_meta, available_tags = self._build_node_classification(vps_monitor)
        wg_map = self.device_registry.get_wireguard_devices()

        where_sql, params, empty = self._build_where_clause(
            ts_col="hour_ts",
            start_ts=start_hour_ts,
            scope=scope,
            metered_nodes=metered_nodes,
            node_meta=node_meta,
            tier=tier,
            tag=tag,
            outbound=outbound,
            client_key=client_key,
            scene=scene,
            include_hourly_dims=True,
        )

        # Available outbounds in the selected time range (unfiltered by outbound so dropdown stays populated)
        avail_ob_rows = self.db.query_all(
            "SELECT DISTINCT outbound FROM traffic_hourly WHERE hour_ts >= ? ORDER BY outbound",
            (start_hour_ts,),
        )
        available_outbounds = [str(r["outbound"]) for r in avail_ob_rows if r.get("outbound")]

        if empty:
            return {
                "range": range_key,
                "scope": scope,
                "filters": {"tier": tier, "tag": tag, "outbound": outbound, "client_key": client_key, "scene": scene},
                "metered_nodes": sorted(metered_nodes),
                "available_tags": available_tags,
                "available_outbounds": available_outbounds,
                "bucket_sec": 3600 if range_key == "24h" else (21600 if range_key == "7d" else 86400),
                "kpis": {
                    "total_bytes": 0,
                    "upload_bytes": 0,
                    "download_bytes": 0,
                    "conn_count": 0,
                    "proxy_bytes": 0,
                    "direct_bytes": 0,
                    "proxy_ratio_pct": 0.0,
                    "metered_bytes": 0,
                    "metered_ratio_pct": 0.0,
                    "top_client": None,
                    "top_domain": None,
                },
                "trend": [],
                "clients": [],
                "domains": [],
                "outbounds": [],
                "scenes": [],
                "collector": self.get_collector_status(),
            }

        # 1. KPI totals
        kpi_row = self.db.query_one(
            f"""
            SELECT
                COALESCE(SUM(upload_bytes), 0) AS up_b,
                COALESCE(SUM(download_bytes), 0) AS dn_b,
                COALESCE(SUM(conn_count), 0) AS conns,
                COALESCE(SUM(CASE WHEN is_proxy = 1 THEN upload_bytes + download_bytes ELSE 0 END), 0) AS proxy_b,
                COALESCE(SUM(CASE WHEN is_proxy = 0 THEN upload_bytes + download_bytes ELSE 0 END), 0) AS direct_b
            FROM traffic_hourly
            WHERE {where_sql}
            """,
            tuple(params),
        ) or {}

        up_b = int(kpi_row.get("up_b") or 0)
        dn_b = int(kpi_row.get("dn_b") or 0)
        total_b = up_b + dn_b
        proxy_b = int(kpi_row.get("proxy_b") or 0)
        direct_b = int(kpi_row.get("direct_b") or 0)
        conns_total = int(kpi_row.get("conns") or 0)

        # Outbounds breakdown
        ob_rows = self.db.query_all(
            f"""
            SELECT
                outbound,
                MAX(is_proxy) AS is_proxy,
                SUM(upload_bytes) AS upload_bytes,
                SUM(download_bytes) AS download_bytes,
                SUM(upload_bytes + download_bytes) AS total_bytes,
                SUM(conn_count) AS conn_count
            FROM traffic_hourly
            WHERE {where_sql}
            GROUP BY outbound
            ORDER BY total_bytes DESC
            """,
            tuple(params),
        )
        metered_b = 0
        outbounds_list: list[dict[str, Any]] = []
        for r in ob_rows:
            ob_name = str(r["outbound"])
            t_b = int(r["total_bytes"] or 0)
            is_m = ob_name in metered_nodes
            if is_m:
                metered_b += t_b
            meta = node_meta.get(ob_name) or {}
            outbounds_list.append({
                "outbound": ob_name,
                "is_proxy": bool(r["is_proxy"]),
                "is_metered": is_m,
                "tier": meta.get("tier", "standard") if bool(r["is_proxy"]) else "direct",
                "tags": list(meta.get("tags") or []),
                "upload_bytes": int(r["upload_bytes"] or 0),
                "download_bytes": int(r["download_bytes"] or 0),
                "total_bytes": t_b,
                "conn_count": int(r["conn_count"] or 0),
                "share_pct": round((t_b / total_b) * 100.0, 1) if total_b > 0 else 0.0,
            })

        # 2. Scenes breakdown
        scene_rows = self.db.query_all(
            f"""
            SELECT
                scene,
                SUM(upload_bytes) AS upload_bytes,
                SUM(download_bytes) AS download_bytes,
                SUM(upload_bytes + download_bytes) AS total_bytes,
                SUM(conn_count) AS conn_count
            FROM traffic_hourly
            WHERE {where_sql}
            GROUP BY scene
            ORDER BY total_bytes DESC
            """,
            tuple(params),
        )
        scenes_list = [
            {
                "scene": str(r["scene"]),
                "upload_bytes": int(r["upload_bytes"] or 0),
                "download_bytes": int(r["download_bytes"] or 0),
                "total_bytes": int(r["total_bytes"] or 0),
                "conn_count": int(r["conn_count"] or 0),
                "share_pct": round((int(r["total_bytes"] or 0) / total_b) * 100.0, 1) if total_b > 0 else 0.0,
            }
            for r in scene_rows
        ]

        # 3. Clients / Containers breakdown
        client_rows = self.db.query_all(
            f"""
            SELECT
                client_key,
                MAX(source_ip) AS source_ip,
                MAX(container_host) AS container_host,
                MAX(container_name) AS container_name,
                SUM(upload_bytes) AS upload_bytes,
                SUM(download_bytes) AS download_bytes,
                SUM(upload_bytes + download_bytes) AS total_bytes,
                SUM(CASE WHEN is_proxy = 1 THEN upload_bytes + download_bytes ELSE 0 END) AS proxy_bytes,
                SUM(conn_count) AS conn_count
            FROM traffic_hourly
            WHERE {where_sql}
            GROUP BY client_key
            ORDER BY total_bytes DESC
            LIMIT 25
            """,
            tuple(params),
        )
        # Per-client metered bytes + top outbound
        client_ob_rows = self.db.query_all(
            f"""
            SELECT client_key, outbound, SUM(upload_bytes + download_bytes) AS total_bytes
            FROM traffic_hourly
            WHERE {where_sql}
            GROUP BY client_key, outbound
            ORDER BY total_bytes DESC
            """,
            tuple(params),
        )
        client_metered_map: dict[str, int] = {}
        client_top_ob_map: dict[str, str] = {}
        for r in client_ob_rows:
            ck = str(r["client_key"])
            ob = str(r["outbound"])
            tb = int(r["total_bytes"] or 0)
            if ck not in client_top_ob_map:
                client_top_ob_map[ck] = ob
            if ob in metered_nodes:
                client_metered_map[ck] = client_metered_map.get(ck, 0) + tb

        clients_list: list[dict[str, Any]] = []
        for r in client_rows:
            ck = str(r["client_key"])
            sip = str(r["source_ip"] or "")
            chost = str(r["container_host"] or "")
            cname = str(r["container_name"] or "")
            dev = self.device_registry.resolve_ip(sip, wg_map=wg_map)
            display_name = f"{chost} · {cname}" if (chost and cname) else dev["display_name"]
            tb = int(r["total_bytes"] or 0)
            clients_list.append({
                "client_key": ck,
                "source_ip": sip,
                "container_host": chost,
                "container_name": cname,
                "display_name": display_name,
                "device_name": dev["display_name"],
                "device_source": "container" if (chost and cname) else dev["source"],
                "upload_bytes": int(r["upload_bytes"] or 0),
                "download_bytes": int(r["download_bytes"] or 0),
                "total_bytes": tb,
                "proxy_bytes": int(r["proxy_bytes"] or 0),
                "metered_bytes": client_metered_map.get(ck, 0),
                "conn_count": int(r["conn_count"] or 0),
                "top_outbound": client_top_ob_map.get(ck, ""),
                "share_pct": round((tb / total_b) * 100.0, 1) if total_b > 0 else 0.0,
            })

        # 4. Domains breakdown
        domain_rows = self.db.query_all(
            f"""
            SELECT
                domain_root,
                MAX(sample_host) AS sample_host,
                SUM(upload_bytes) AS upload_bytes,
                SUM(download_bytes) AS download_bytes,
                SUM(upload_bytes + download_bytes) AS total_bytes,
                SUM(conn_count) AS conn_count
            FROM traffic_hourly
            WHERE {where_sql}
            GROUP BY domain_root
            ORDER BY total_bytes DESC
            LIMIT 30
            """,
            tuple(params),
        )
        # Primary scene/outbound/rule per domain
        dom_detail_rows = self.db.query_all(
            f"""
            SELECT domain_root, scene, outbound, rule, SUM(upload_bytes + download_bytes) AS tb
            FROM traffic_hourly
            WHERE {where_sql}
            GROUP BY domain_root, scene, outbound, rule
            ORDER BY tb DESC
            """,
            tuple(params),
        )
        dom_primary: dict[str, tuple[str, str, str]] = {}
        for r in dom_detail_rows:
            dr = str(r["domain_root"])
            if dr not in dom_primary:
                dom_primary[dr] = (str(r["scene"]), str(r["outbound"]), str(r["rule"]))

        domains_list: list[dict[str, Any]] = []
        for r in domain_rows:
            dr = str(r["domain_root"])
            tb = int(r["total_bytes"] or 0)
            p_scene, p_ob, p_rule = dom_primary.get(dr, ("", "", ""))
            domains_list.append({
                "domain_root": dr,
                "sample_host": str(r["sample_host"] or dr),
                "upload_bytes": int(r["upload_bytes"] or 0),
                "download_bytes": int(r["download_bytes"] or 0),
                "total_bytes": tb,
                "conn_count": int(r["conn_count"] or 0),
                "primary_scene": p_scene,
                "primary_outbound": p_ob,
                "primary_rule": p_rule,
                "is_leak": is_leak_entry(p_rule, p_scene),
                "is_metered": p_ob in metered_nodes,
                "share_pct": round((tb / total_b) * 100.0, 1) if total_b > 0 else 0.0,
            })

        # 5. Trend series (metered / other_proxy / direct + per-outbound)
        trend_points, bucket_sec = self._build_trend(
            range_key=range_key,
            scope=scope,
            metered_nodes=metered_nodes,
            node_meta=node_meta,
            tier=tier,
            tag=tag,
            outbound=outbound,
            client_key=client_key,
            scene=scene,
            now_ts=now,
        )

        top_client = clients_list[0] if clients_list else None
        top_domain = domains_list[0] if domains_list else None

        return {
            "range": range_key,
            "scope": scope,
            "filters": {"tier": tier, "tag": tag, "outbound": outbound, "client_key": client_key, "scene": scene},
            "metered_nodes": sorted(metered_nodes),
            "available_tags": available_tags,
            "available_outbounds": available_outbounds,
            "bucket_sec": bucket_sec,
            "kpis": {
                "total_bytes": total_b,
                "upload_bytes": up_b,
                "download_bytes": dn_b,
                "conn_count": conns_total,
                "proxy_bytes": proxy_b,
                "direct_bytes": direct_b,
                "proxy_ratio_pct": round((proxy_b / total_b) * 100.0, 1) if total_b > 0 else 0.0,
                "metered_bytes": metered_b,
                "metered_ratio_pct": round((metered_b / total_b) * 100.0, 1) if total_b > 0 else 0.0,
                "top_client": (
                    {
                        "client_key": top_client["client_key"],
                        "display_name": top_client["display_name"],
                        "source_ip": top_client["source_ip"],
                        "container_host": top_client["container_host"],
                        "container_name": top_client["container_name"],
                        "total_bytes": top_client["total_bytes"],
                    }
                    if top_client
                    else None
                ),
                "top_domain": (
                    {
                        "domain_root": top_domain["domain_root"],
                        "sample_host": top_domain["sample_host"],
                        "total_bytes": top_domain["total_bytes"],
                        "primary_scene": top_domain["primary_scene"],
                        "primary_outbound": top_domain["primary_outbound"],
                    }
                    if top_domain
                    else None
                ),
            },
            "trend": trend_points,
            "clients": clients_list,
            "domains": domains_list,
            "outbounds": outbounds_list,
            "scenes": scenes_list,
            "collector": self.get_collector_status(),
        }

    def _build_trend(
        self,
        *,
        range_key: str,
        scope: str,
        metered_nodes: set[str],
        node_meta: dict[str, dict[str, Any]],
        tier: str,
        tag: str,
        outbound: str,
        client_key: str,
        scene: str,
        now_ts: float,
    ) -> tuple[list[dict[str, Any]], int]:
        use_5m = False
        if range_key == "24h" and not client_key and not scene:
            # Use 5m granularity when collected 5m span is short (<= 3h) for crisp real-time feedback
            span = self.db.query_one(
                "SELECT MIN(bucket_ts) AS mn, MAX(bucket_ts) AS mx, COUNT(*) AS cnt FROM traffic_5m WHERE bucket_ts >= ?",
                (int(now_ts) - 86400,),
            ) or {}
            if int(span.get("cnt") or 0) > 0:
                mn = int(span.get("mn") or 0)
                mx = int(span.get("mx") or 0)
                if (mx - mn) <= 3 * 3600:
                    use_5m = True

        if use_5m:
            bucket_sec = 300
            start_ts = ((int(now_ts) - 86400) // 300) * 300
            where_sql, params, empty = self._build_where_clause(
                ts_col="bucket_ts",
                start_ts=start_ts,
                scope=scope,
                metered_nodes=metered_nodes,
                node_meta=node_meta,
                tier=tier,
                tag=tag,
                outbound=outbound,
                include_hourly_dims=False,
            )
            if empty:
                return [], bucket_sec
            rows = self.db.query_all(
                f"""
                SELECT bucket_ts AS ts, outbound, MAX(is_proxy) AS is_proxy,
                       SUM(upload_bytes) AS up_b, SUM(download_bytes) AS dn_b
                FROM traffic_5m
                WHERE {where_sql}
                GROUP BY bucket_ts, outbound
                ORDER BY bucket_ts ASC
                """,
                tuple(params),
            )
        else:
            if range_key == "24h":
                bucket_sec = 3600
                start_ts = ((int(now_ts) - 86400) // 3600) * 3600
            elif range_key == "7d":
                bucket_sec = 6 * 3600
                start_ts = ((int(now_ts) - 7 * 86400) // 3600) * 3600
            else:
                bucket_sec = 86400
                start_ts = ((int(now_ts) - 30 * 86400) // 3600) * 3600

            where_sql, params, empty = self._build_where_clause(
                ts_col="hour_ts",
                start_ts=start_ts,
                scope=scope,
                metered_nodes=metered_nodes,
                node_meta=node_meta,
                tier=tier,
                tag=tag,
                outbound=outbound,
                client_key=client_key,
                scene=scene,
                include_hourly_dims=True,
            )
            if empty:
                return [], bucket_sec

            rows = self.db.query_all(
                f"""
                SELECT (hour_ts / ?) * ? AS ts, outbound, MAX(is_proxy) AS is_proxy,
                       SUM(upload_bytes) AS up_b, SUM(download_bytes) AS dn_b
                FROM traffic_hourly
                WHERE {where_sql}
                GROUP BY ts, outbound
                ORDER BY ts ASC
                """,
                (bucket_sec, bucket_sec, *params),
            )

        buckets: dict[int, dict[str, Any]] = {}
        for r in rows:
            ts = int(r["ts"])
            ob = str(r["outbound"])
            is_p = bool(r["is_proxy"])
            up_b = int(r["up_b"] or 0)
            dn_b = int(r["dn_b"] or 0)
            tb = up_b + dn_b

            b = buckets.get(ts)
            if b is None:
                b = {
                    "ts": ts,
                    "upload_bytes": 0,
                    "download_bytes": 0,
                    "total_bytes": 0,
                    "metered_bytes": 0,
                    "other_proxy_bytes": 0,
                    "direct_bytes": 0,
                    "by_outbound": {},
                }
                buckets[ts] = b

            b["upload_bytes"] += up_b
            b["download_bytes"] += dn_b
            b["total_bytes"] += tb
            if not is_p:
                b["direct_bytes"] += tb
            elif ob in metered_nodes:
                b["metered_bytes"] += tb
            else:
                b["other_proxy_bytes"] += tb
            b["by_outbound"][ob] = b["by_outbound"].get(ob, 0) + tb

        if not buckets:
            return [], bucket_sec

        # Fill contiguous time slots cleanly (cap to sensible chart slot count)
        sorted_ts = sorted(buckets.keys())
        if use_5m:
            # Show from min observed bucket to current 5m bucket (at least last 12 slots if sparse)
            end_ts = (int(now_ts) // 300) * 300
            min_ts = min(sorted_ts[0], end_ts - 11 * 300)
            slot_list = list(range(min_ts, end_ts + 1, 300))
            if len(slot_list) > 48:
                slot_list = slot_list[-48:]
        else:
            end_ts = (int(now_ts) // bucket_sec) * bucket_sec
            if range_key == "24h":
                min_ts = end_ts - 23 * 3600
            elif range_key == "7d":
                min_ts = end_ts - 27 * (6 * 3600)
            else:
                min_ts = end_ts - 29 * 86400
            slot_list = list(range(min_ts, end_ts + 1, bucket_sec))

        points: list[dict[str, Any]] = []
        for ts in slot_list:
            b = buckets.get(ts)
            dt_local = datetime.fromtimestamp(ts).astimezone()
            if bucket_sec <= 3600:
                label = dt_local.strftime("%H:%M")
            elif bucket_sec < 86400:
                label = dt_local.strftime("%m-%d %H:00")
            else:
                label = dt_local.strftime("%m-%d")

            if b is None:
                points.append({
                    "ts": ts,
                    "label": label,
                    "upload_bytes": 0,
                    "download_bytes": 0,
                    "total_bytes": 0,
                    "metered_bytes": 0,
                    "other_proxy_bytes": 0,
                    "direct_bytes": 0,
                    "by_outbound": {},
                })
            else:
                # Keep top 5 outbounds in each bucket tooltip to stay lightweight
                top_ob = dict(sorted(b["by_outbound"].items(), key=lambda kv: kv[1], reverse=True)[:5])
                points.append({
                    "ts": ts,
                    "label": label,
                    "upload_bytes": b["upload_bytes"],
                    "download_bytes": b["download_bytes"],
                    "total_bytes": b["total_bytes"],
                    "metered_bytes": b["metered_bytes"],
                    "other_proxy_bytes": b["other_proxy_bytes"],
                    "direct_bytes": b["direct_bytes"],
                    "by_outbound": top_ob,
                })

        return points, bucket_sec

    def query_leaks(
        self,
        ruleset_index: RulesetIndex,
        vps_monitor: VPSMonitorService,
        *,
        range_key: str = "24h",
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Audit top domains falling through to `final` / `🐠 漏网之鱼`, enriched with geosite.dat suggestions."""
        now = time.time() if now_ts is None else float(now_ts)
        window_sec = 7 * 86400 if range_key == "7d" else 86400
        start_hour_ts = ((int(now) - window_sec) // 3600) * 3600

        metered_nodes, _, _ = self._build_node_classification(vps_monitor)
        wg_map = self.device_registry.get_wireguard_devices()
        try:
            policy = self.store.read_draft_policy()
        except Exception:
            policy = {}

        totals = self.db.query_one(
            """
            SELECT
                COALESCE(SUM(CASE WHEN is_proxy = 1 THEN upload_bytes + download_bytes ELSE 0 END), 0) AS proxy_b,
                COALESCE(SUM(CASE
                    WHEN LOWER(rule) IN ('final', 'match', '') OR LOWER(rule) LIKE 'final%' OR scene LIKE '%漏网之鱼%'
                    THEN upload_bytes + download_bytes ELSE 0 END), 0) AS leak_b
            FROM traffic_hourly
            WHERE hour_ts >= ?
            """,
            (start_hour_ts,),
        ) or {}

        proxy_b = int(totals.get("proxy_b") or 0)
        leak_b = int(totals.get("leak_b") or 0)

        rows = self.db.query_all(
            """
            SELECT
                domain_root,
                MAX(sample_host) AS sample_host,
                SUM(upload_bytes) AS upload_bytes,
                SUM(download_bytes) AS download_bytes,
                SUM(upload_bytes + download_bytes) AS total_bytes,
                SUM(conn_count) AS conn_count
            FROM traffic_hourly
            WHERE hour_ts >= ?
              AND (LOWER(rule) IN ('final', 'match', '') OR LOWER(rule) LIKE 'final%' OR scene LIKE '%漏网之鱼%')
            GROUP BY domain_root
            ORDER BY total_bytes DESC
            LIMIT 25
            """,
            (start_hour_ts,),
        )

        # Find top client & top outbound per leaked domain
        detail_rows = self.db.query_all(
            """
            SELECT domain_root, client_key, MAX(source_ip) AS source_ip,
                   MAX(container_host) AS container_host, MAX(container_name) AS container_name,
                   outbound, SUM(upload_bytes + download_bytes) AS tb
            FROM traffic_hourly
            WHERE hour_ts >= ?
              AND (LOWER(rule) IN ('final', 'match', '') OR LOWER(rule) LIKE 'final%' OR scene LIKE '%漏网之鱼%')
            GROUP BY domain_root, client_key, outbound
            ORDER BY tb DESC
            """,
            (start_hour_ts,),
        )
        top_meta: dict[str, dict[str, Any]] = {}
        for r in detail_rows:
            dr = str(r["domain_root"])
            if dr not in top_meta:
                chost = str(r["container_host"] or "")
                cname = str(r["container_name"] or "")
                sip = str(r["source_ip"] or "")
                dev = self.device_registry.resolve_ip(sip, wg_map=wg_map)
                top_meta[dr] = {
                    "top_outbound": str(r["outbound"]),
                    "top_client": f"{chost} · {cname}" if (chost and cname) else dev["display_name"],
                    "is_metered": str(r["outbound"]) in metered_nodes,
                }

        items: list[dict[str, Any]] = []
        for r in rows:
            dr = str(r["domain_root"])
            sample_host = str(r["sample_host"] or dr)
            meta = top_meta.get(dr, {})
            suggestions: list[dict[str, Any]] = []
            broad_suggestions: list[str] = []

            if ruleset_index.is_geosite_ready and not is_ip_address(dr):
                lookup = ruleset_index.lookup_domain(sample_host or dr, policy=policy)
                for s in (lookup.get("specific") or [])[:3]:
                    suggestions.append({
                        "category": s["category"],
                        "surge_list": s.get("surge_list"),
                        "domain_count": s.get("domain_count", 0),
                        "in_policy": bool(s.get("in_policy")),
                    })
                broad_suggestions = [b["category"] for b in (lookup.get("broad") or [])[:3]]

            items.append({
                "domain_root": dr,
                "sample_host": sample_host,
                "is_ip": is_ip_address(dr),
                "upload_bytes": int(r["upload_bytes"] or 0),
                "download_bytes": int(r["download_bytes"] or 0),
                "total_bytes": int(r["total_bytes"] or 0),
                "conn_count": int(r["conn_count"] or 0),
                "top_outbound": meta.get("top_outbound", ""),
                "top_client": meta.get("top_client", ""),
                "is_metered": bool(meta.get("is_metered")),
                "suggested_geosites": suggestions,
                "broad_geosites": broad_suggestions,
            })

        return {
            "range": range_key,
            "total_leak_bytes": leak_b,
            "total_proxy_bytes": proxy_b,
            "leak_ratio_pct": round((leak_b / proxy_b) * 100.0, 1) if proxy_b > 0 else 0.0,
            "geosite_ready": ruleset_index.is_geosite_ready,
            "items": items,
        }

    def query_quota_forecast(
        self,
        vps_monitor: VPSMonitorService,
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Combine official VPS quota usage with recent daily burn rates from SQLite to predict cycle exhaustion."""
        now = time.time() if now_ts is None else float(now_ts)
        start_7d = ((int(now) - 7 * 86400) // 3600) * 3600
        wg_map = self.device_registry.get_wireguard_devices()

        # Earliest data point in last 7 days across DB (determines actual observation window length)
        earliest_row = self.db.query_one(
            "SELECT MIN(hour_ts) AS min_ts FROM traffic_hourly WHERE hour_ts >= ?",
            (start_7d,),
        ) or {}
        global_min_ts = earliest_row.get("min_ts")
        if global_min_ts is not None:
            global_sample_hours = max(1.0, min(168.0, (now - float(global_min_ts)) / 3600.0))
        else:
            global_sample_hours = 0.0

        forecasts: list[dict[str, Any]] = []
        for mon in vps_monitor.list_monitors():
            if not mon.get("enabled"):
                continue
            usage = mon.get("usage")
            if not isinstance(usage, dict) or int(usage.get("plan_bytes") or 0) <= 0:
                continue

            node_name = str(mon.get("node_name") or "").strip()
            plan_bytes = int(usage["plan_bytes"])
            used_bytes = int(usage.get("used_bytes") or 0)
            remaining_bytes = int(usage.get("remaining_bytes") or max(0, plan_bytes - used_bytes))
            used_pct = float(usage.get("used_pct") or 0.0)
            multiplier = float(usage.get("multiplier") or 1.0)
            if multiplier <= 0:
                multiplier = 1.0
            days_until_reset = usage.get("days_until_reset")

            observed_bytes = 0
            node_sample_hours = global_sample_hours
            top_clients: list[dict[str, Any]] = []
            top_domains: list[dict[str, Any]] = []

            if node_name:
                obs_row = self.db.query_one(
                    """
                    SELECT
                        COALESCE(SUM(upload_bytes + download_bytes), 0) AS tb,
                        MIN(hour_ts) AS min_ts
                    FROM traffic_hourly
                    WHERE hour_ts >= ? AND outbound = ?
                    """,
                    (start_7d, node_name),
                ) or {}
                observed_bytes = int(obs_row.get("tb") or 0)
                if node_sample_hours <= 0 and obs_row.get("min_ts") is not None:
                    node_sample_hours = max(1.0, min(168.0, (now - float(obs_row["min_ts"])) / 3600.0))

                c_rows = self.db.query_all(
                    """
                    SELECT client_key, MAX(source_ip) AS source_ip,
                           MAX(container_host) AS container_host, MAX(container_name) AS container_name,
                           SUM(upload_bytes + download_bytes) AS total_bytes
                    FROM traffic_hourly
                    WHERE hour_ts >= ? AND outbound = ?
                    GROUP BY client_key
                    ORDER BY total_bytes DESC
                    LIMIT 5
                    """,
                    (start_7d, node_name),
                )
                for r in c_rows:
                    chost = str(r["container_host"] or "")
                    cname = str(r["container_name"] or "")
                    sip = str(r["source_ip"] or "")
                    dev = self.device_registry.resolve_ip(sip, wg_map=wg_map)
                    top_clients.append({
                        "client_key": str(r["client_key"]),
                        "display_name": f"{chost} · {cname}" if (chost and cname) else dev["display_name"],
                        "total_bytes": int(r["total_bytes"] or 0),
                        "billed_bytes": int(round(int(r["total_bytes"] or 0) * multiplier)),
                    })

                d_rows = self.db.query_all(
                    """
                    SELECT domain_root, MAX(sample_host) AS sample_host,
                           SUM(upload_bytes + download_bytes) AS total_bytes
                    FROM traffic_hourly
                    WHERE hour_ts >= ? AND outbound = ?
                    GROUP BY domain_root
                    ORDER BY total_bytes DESC
                    LIMIT 5
                    """,
                    (start_7d, node_name),
                )
                for r in d_rows:
                    top_domains.append({
                        "domain_root": str(r["domain_root"]),
                        "sample_host": str(r["sample_host"] or r["domain_root"]),
                        "total_bytes": int(r["total_bytes"] or 0),
                        "billed_bytes": int(round(int(r["total_bytes"] or 0) * multiplier)),
                    })

            if observed_bytes > 0 and node_sample_hours > 0:
                sample_days = node_sample_hours / 24.0
                daily_raw_bytes = observed_bytes / sample_days
                daily_avg_bytes = int(round(daily_raw_bytes * multiplier))
                rate_source = "observed"
                low_confidence = node_sample_hours < 24.0
                sample_window_hours = round(node_sample_hours, 1)
                if node_sample_hours < 24.0:
                    sample_window_label = f"基于近 {round(node_sample_hours, 1)} 小时实测样本（积累中）"
                else:
                    sample_window_label = f"基于近 {round(sample_days, 1)} 天实测日均"
            elif days_until_reset is not None and 0 <= int(days_until_reset) < 30 and used_bytes > 0:
                elapsed_days = max(1.0, 30.0 - float(days_until_reset))
                daily_avg_bytes = int(round(used_bytes / elapsed_days))
                rate_source = "cycle_average"
                low_confidence = True
                sample_window_hours = round(elapsed_days * 24.0, 1)
                sample_window_label = f"尚无本地节点流量样本，按本周期已过 {int(round(elapsed_days))} 天均值估算"
            else:
                daily_avg_bytes = 0
                rate_source = "none"
                low_confidence = True
                sample_window_hours = 0.0
                sample_window_label = "暂无近期流量消耗样本"

            if days_until_reset is not None:
                rem_days = max(0, int(days_until_reset))
                projected_used_bytes = int(used_bytes + daily_avg_bytes * rem_days)
                projected_pct = round((projected_used_bytes / plan_bytes) * 100.0, 1)
                will_exceed = projected_used_bytes > plan_bytes
            else:
                projected_used_bytes = used_bytes
                projected_pct = used_pct
                will_exceed = used_bytes >= plan_bytes

            days_to_exhaust = round(remaining_bytes / daily_avg_bytes, 1) if daily_avg_bytes > 0 else None

            forecasts.append({
                "monitor_id": mon["id"],
                "name": mon["name"],
                "node_name": node_name,
                "provider": mon["provider"],
                "status": mon["status"],
                "warn_threshold_pct": mon["warn_threshold_pct"],
                "plan_bytes": plan_bytes,
                "used_bytes": used_bytes,
                "remaining_bytes": remaining_bytes,
                "used_pct": used_pct,
                "multiplier": multiplier,
                "days_until_reset": days_until_reset,
                "next_reset_iso": usage.get("next_reset_iso"),
                "observed_7d_bytes": observed_bytes,
                "daily_avg_bytes": daily_avg_bytes,
                "projected_used_bytes": projected_used_bytes,
                "projected_pct": projected_pct,
                "will_exceed": will_exceed,
                "days_to_exhaust": days_to_exhaust,
                "rate_source": rate_source,
                "low_confidence": low_confidence,
                "sample_window_hours": sample_window_hours,
                "sample_window_label": sample_window_label,
                "top_clients": top_clients,
                "top_domains": top_domains,
            })

        return {"monitors": forecasts}
