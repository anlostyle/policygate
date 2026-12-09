"""conn-agent: Zero-eBPF, pure-userspace Docker container connection attribution agent.

Attributes outbound TCP/UDP connections from Docker hosts (bridge, host, and macvlan/br0)
using:
1. Docker Engine Unix socket API (/var/run/docker.sock) -> bridge IP map & mnt_ns map
2. Linux ctnetlink (AF_NETLINK / NETLINK_NETFILTER) real-time NEW events + periodic dump
   (with /proc/net/nf_conntrack fallback) -> bridge NAT attribution
3. Rate-limited on-demand `ss -tunapH` + /proc/{pid}/ns/mnt -> host-network container attribution

Pure Python 3.12 stdlib (zero third-party pip dependencies, ~20-35 MB RAM).
"""
from __future__ import annotations

import errno
import http.client
import json
import logging
import os
import re
import signal
import socket
import struct
import subprocess
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [conn-agent] %(message)s",
)
logger = logging.getLogger("conn-agent")

# Netlink & nfnetlink constants
NETLINK_NETFILTER = 12
NLMSG_NOOP = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLMSG_OVERRUN = 4

NLM_F_REQUEST = 0x0001
NLM_F_ROOT = 0x0100
NLM_F_MATCH = 0x0200
NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH

NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_NEW = 0
IPCTNL_MSG_CT_GET = 1

NFNLGRP_CONNTRACK_NEW = 1

# Conntrack Netlink attributes
CTA_TUPLE_ORIG = 1
CTA_TUPLE_REPLY = 2
CTA_TUPLE_IP = 1
CTA_TUPLE_PROTO = 2
CTA_IP_V4_SRC = 1
CTA_IP_V4_DST = 2
CTA_IP_V6_SRC = 3
CTA_IP_V6_DST = 4
CTA_PROTO_NUM = 1
CTA_PROTO_SRC_PORT = 2
CTA_PROTO_DST_PORT = 3

NLA_TYPE_MASK = 0x3FFF

PROTO_MAP = {
    6: "tcp",
    17: "udp",
}

_PID_RE = re.compile(r"pid=(\d+)")
_CONNTRACK_KV_RE = re.compile(r"(src|dst|sport|dport)=([^\s]+)")


def _align4(n: int) -> int:
    return (n + 3) & ~3


def _normalize_proto(proto: str | int | None) -> str:
    if isinstance(proto, int):
        return PROTO_MAP.get(proto, "")
    s = str(proto or "").strip().lower()
    if s.startswith("tcp"):
        return "tcp"
    if s.startswith("udp"):
        return "udp"
    return s


def _normalize_ip(ip: str | None) -> str:
    s = str(ip or "").strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        s = s.split("%", 1)[0]
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    return s


@dataclass(frozen=True)
class ConntrackTuple:
    proto: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int


@dataclass(frozen=True)
class ConntrackEntry:
    orig: ConntrackTuple
    reply: ConntrackTuple


@dataclass
class ContainerInfo:
    id: str
    name: str
    network_mode: str
    ips: list[str] = field(default_factory=list)
    networks: dict[str, str] = field(default_factory=dict)
    pid: int = 0
    mnt_ns: str = ""


class BoundedTTLCache:
    """Thread-safe bounded LRU+TTL dictionary."""

    def __init__(self, ttl_sec: float = 60.0, max_entries: int = 20000) -> None:
        self.ttl_sec = float(ttl_sec)
        self.max_entries = int(max_entries)
        self._lock = threading.Lock()
        self._data: OrderedDict[Any, tuple[float, dict[str, Any]]] = OrderedDict()

    def set(self, key: Any, value: dict[str, Any], now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._data[key] = (ts, value)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)

    def get(self, key: Any, now: float | None = None) -> dict[str, Any] | None:
        ts_now = time.monotonic() if now is None else now
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            ts, val = item
            if (ts_now - ts) > self.ttl_sec:
                del self._data[key]
                return None
            return val

    def prune(self, now: float | None = None) -> int:
        ts_now = time.monotonic() if now is None else now
        removed = 0
        with self._lock:
            expired = [k for k, (ts, _) in self._data.items() if (ts_now - ts) > self.ttl_sec]
            for k in expired:
                del self._data[k]
                removed += 1
        return removed

    def size(self) -> int:
        with self._lock:
            return len(self._data)


# ---------------------------------------------------------------------------
# Netlink ctnetlink & /proc/net/nf_conntrack Parsers
# ---------------------------------------------------------------------------


def _iter_nlattrs(buf: bytes | memoryview, start: int, end: int):
    pos = start
    while pos + 4 <= end:
        nla_len, nla_type = struct.unpack_from("=HH", buf, pos)
        if nla_len < 4 or pos + nla_len > end:
            break
        yield nla_type & NLA_TYPE_MASK, pos + 4, pos + nla_len
        pos += _align4(nla_len)


def _parse_cta_tuple(buf: memoryview, start: int, end: int) -> ConntrackTuple | None:
    src_ip = ""
    dst_ip = ""
    proto = ""
    src_port = 0
    dst_port = 0

    for attr_type, a_start, a_end in _iter_nlattrs(buf, start, end):
        if attr_type == CTA_TUPLE_IP:
            for ip_type, i_start, i_end in _iter_nlattrs(buf, a_start, a_end):
                length = i_end - i_start
                if ip_type == CTA_IP_V4_SRC and length == 4:
                    src_ip = socket.inet_ntop(socket.AF_INET, bytes(buf[i_start:i_end]))
                elif ip_type == CTA_IP_V4_DST and length == 4:
                    dst_ip = socket.inet_ntop(socket.AF_INET, bytes(buf[i_start:i_end]))
                elif ip_type == CTA_IP_V6_SRC and length == 16:
                    src_ip = socket.inet_ntop(socket.AF_INET6, bytes(buf[i_start:i_end]))
                elif ip_type == CTA_IP_V6_DST and length == 16:
                    dst_ip = socket.inet_ntop(socket.AF_INET6, bytes(buf[i_start:i_end]))
        elif attr_type == CTA_TUPLE_PROTO:
            for p_type, p_start, p_end in _iter_nlattrs(buf, a_start, a_end):
                length = p_end - p_start
                if p_type == CTA_PROTO_NUM and length >= 1:
                    proto_num = buf[p_start]
                    proto = PROTO_MAP.get(proto_num, "")
                elif p_type == CTA_PROTO_SRC_PORT and length >= 2:
                    src_port = struct.unpack_from("!H", buf, p_start)[0]
                elif p_type == CTA_PROTO_DST_PORT and length >= 2:
                    dst_port = struct.unpack_from("!H", buf, p_start)[0]

    if not proto or not src_ip or not dst_ip:
        return None
    return ConntrackTuple(
        proto=proto,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
    )


def parse_ctnetlink_messages(raw: bytes) -> tuple[list[ConntrackEntry], bool, int | None]:
    """Parse one or more netlink messages from a recv() buffer.

    Returns (entries, saw_done, error_code_if_any).
    """
    mv = memoryview(raw)
    total = len(mv)
    off = 0
    entries: list[ConntrackEntry] = []
    saw_done = False
    err_code: int | None = None

    while off + 16 <= total:
        nlmsg_len, nlmsg_type, _nlmsg_flags, _nlmsg_seq, _nlmsg_pid = struct.unpack_from("=IHHII", mv, off)
        if nlmsg_len < 16 or off + nlmsg_len > total:
            break

        if nlmsg_type == NLMSG_DONE:
            saw_done = True
            break
        if nlmsg_type == NLMSG_ERROR:
            if off + 20 <= total:
                err_code = struct.unpack_from("=i", mv, off + 16)[0]
            saw_done = True
            break
        if nlmsg_type in (NLMSG_NOOP, NLMSG_OVERRUN):
            off += _align4(nlmsg_len)
            continue

        subsys = (nlmsg_type >> 8) & 0xFF
        msg_op = nlmsg_type & 0xFF
        if subsys == NFNL_SUBSYS_CTNETLINK and msg_op in (IPCTNL_MSG_CT_NEW, IPCTNL_MSG_CT_GET):
            payload_start = off + 16 + 4  # nlmsghdr (16) + nfgenmsg (4)
            payload_end = off + nlmsg_len
            if payload_start < payload_end:
                orig_t: ConntrackTuple | None = None
                reply_t: ConntrackTuple | None = None
                for attr_type, a_start, a_end in _iter_nlattrs(mv, payload_start, payload_end):
                    if attr_type == CTA_TUPLE_ORIG:
                        orig_t = _parse_cta_tuple(mv, a_start, a_end)
                    elif attr_type == CTA_TUPLE_REPLY:
                        reply_t = _parse_cta_tuple(mv, a_start, a_end)
                if orig_t is not None and reply_t is not None:
                    entries.append(ConntrackEntry(orig=orig_t, reply=reply_t))

        off += _align4(nlmsg_len)

    return entries, saw_done, err_code


def build_ct_dump_request(seq: int = 1, family: int = socket.AF_INET) -> bytes:
    """Build an IPCTNL_MSG_CT_GET | NLM_F_DUMP netlink request packet."""
    nfgen = struct.pack("=BBH", family, 0, 0)
    msg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET
    flags = NLM_F_REQUEST | NLM_F_DUMP
    hdr = struct.pack("=IHHII", 16 + len(nfgen), msg_type, flags, seq, 0)
    return hdr + nfgen


def parse_proc_nf_conntrack(text: str) -> list[ConntrackEntry]:
    """Parse /proc/net/nf_conntrack text lines into ConntrackEntry list."""
    entries: list[ConntrackEntry] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        proto = _normalize_proto(parts[2])
        if proto not in ("tcp", "udp"):
            continue
        # Extract sequential src/dst/sport/dport pairs (first 4 = orig, next 4 = reply)
        orig_vals: dict[str, str] = {}
        reply_vals: dict[str, str] = {}
        for k, v in _CONNTRACK_KV_RE.findall(line):
            if k not in orig_vals:
                orig_vals[k] = v
            elif k not in reply_vals:
                reply_vals[k] = v
            if len(reply_vals) == 4:
                break
        if len(orig_vals) == 4 and len(reply_vals) == 4:
            try:
                orig = ConntrackTuple(
                    proto=proto,
                    src_ip=_normalize_ip(orig_vals["src"]),
                    dst_ip=_normalize_ip(orig_vals["dst"]),
                    src_port=int(orig_vals["sport"]),
                    dst_port=int(orig_vals["dport"]),
                )
                reply = ConntrackTuple(
                    proto=proto,
                    src_ip=_normalize_ip(reply_vals["src"]),
                    dst_ip=_normalize_ip(reply_vals["dst"]),
                    src_port=int(reply_vals["sport"]),
                    dst_port=int(reply_vals["dport"]),
                )
                entries.append(ConntrackEntry(orig=orig, reply=reply))
            except ValueError:
                continue
    return entries


# ---------------------------------------------------------------------------
# `ss -tunapH` Parser
# ---------------------------------------------------------------------------


def _split_addr_port(token: str) -> tuple[str, int] | None:
    s = token.strip()
    if not s or ":" not in s:
        return None
    if s.startswith("["):
        idx = s.rfind("]:")
        if idx == -1:
            return None
        addr = s[1:idx]
        port_str = s[idx + 2 :]
    else:
        idx = s.rfind(":")
        addr = s[:idx]
        port_str = s[idx + 1 :]
    if not port_str.isdigit():
        return None
    return _normalize_ip(addr), int(port_str)


def parse_ss_output(text: str) -> list[tuple[str, str, int, list[int]]]:
    """Parse `ss -tunapH` output -> list of (proto, local_ip, local_port, [pids])."""
    rows: list[tuple[str, str, int, list[int]]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 6)
        if len(parts) < 7:
            continue
        proto = _normalize_proto(parts[0])
        if proto not in ("tcp", "udp"):
            continue
        parsed_local = _split_addr_port(parts[4])
        if not parsed_local:
            continue
        local_ip, local_port = parsed_local
        pids = [int(m) for m in _PID_RE.findall(parts[6])]
        if pids:
            rows.append((proto, local_ip, local_port, pids))
    return rows


# ---------------------------------------------------------------------------
# Docker Engine Unix Socket Client (Zero external deps)
# ---------------------------------------------------------------------------


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._sock_path)
        self.sock = sock


class DockerSocketClient:
    def __init__(self, sock_path: str = "/var/run/docker.sock") -> None:
        self.sock_path = sock_path

    def get_json(self, path: str, timeout: float = 5.0) -> Any:
        conn = UnixHTTPConnection(self.sock_path, timeout=timeout)
        try:
            conn.request("GET", path, headers={"Host": "docker"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"Docker API {path} returned HTTP {resp.status}")
            return json.loads(body.decode("utf-8"))
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Core Attribution Agent
# ---------------------------------------------------------------------------


class ConnAgent:
    def __init__(
        self,
        host_label: str,
        host_ip: str = "",
        docker_sock: str = "/var/run/docker.sock",
        cache_ttl_sec: float = 60.0,
        cache_max_entries: int = 20000,
        docker_refresh_sec: float = 10.0,
        ct_resync_sec: float = 15.0,
        ss_min_interval_sec: float = 2.0,
        proc_root: str = "/proc",
    ) -> None:
        self.host_label = host_label or socket.gethostname()
        self.host_ip = _normalize_ip(host_ip)
        self.docker_sock = docker_sock
        self.docker_client = DockerSocketClient(docker_sock)
        self.docker_refresh_sec = float(docker_refresh_sec)
        self.ct_resync_sec = float(ct_resync_sec)
        self.ss_min_interval_sec = float(ss_min_interval_sec)
        self.proc_root = proc_root

        self.bridge_cache = BoundedTTLCache(ttl_sec=cache_ttl_sec, max_entries=cache_max_entries)
        self.host_cache = BoundedTTLCache(ttl_sec=cache_ttl_sec, max_entries=cache_max_entries)

        self._index_lock = threading.RLock()
        self._containers: list[ContainerInfo] = []
        self._bridge_ip_map: dict[str, ContainerInfo] = {}
        self._mnt_ns_map: dict[str, ContainerInfo] = {}
        self._pid_by_cid: dict[str, int] = {}
        self._host_mnt_ns: str = self._read_mnt_ns(1)

        self._ss_lock = threading.Lock()
        self._last_ss_ts: float = 0.0

        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

        self._ctnetlink_ok: bool = False
        self._ctnetlink_events: int = 0
        self._conntrack_source: str = "init"
        self._last_docker_error: str | None = None
        self._last_ct_error: str | None = None

    def _read_mnt_ns(self, pid: int) -> str:
        if pid <= 0:
            return ""
        try:
            return os.readlink(os.path.join(self.proc_root, str(pid), "ns", "mnt"))
        except OSError:
            return ""

    # ---------------- Docker Container Index ----------------

    def refresh_containers(self) -> int:
        """Query Docker Engine over Unix socket and rebuild bridge_ip_map & mnt_ns_map."""
        try:
            raw_list = self.docker_client.get_json("/containers/json")
        except Exception as exc:
            self._last_docker_error = str(exc)
            logger.warning("Docker container refresh failed: %s", exc)
            return 0

        self._last_docker_error = None
        if not self._host_mnt_ns:
            self._host_mnt_ns = self._read_mnt_ns(1)

        containers: list[ContainerInfo] = []
        bridge_ip_map: dict[str, ContainerInfo] = {}
        mnt_ns_map: dict[str, ContainerInfo] = {}
        new_pid_by_cid: dict[str, int] = {}

        for item in raw_list or []:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("Id") or "")
            if not cid:
                continue
            names = item.get("Names") or []
            raw_name = str(names[0]) if names else cid[:12]
            cname = raw_name.lstrip("/")
            net_mode = str((item.get("HostConfig") or {}).get("NetworkMode") or "default")

            nets_raw = (item.get("NetworkSettings") or {}).get("Networks") or {}
            ips: list[str] = []
            networks: dict[str, str] = {}
            for net_name, net_cfg in nets_raw.items():
                if not isinstance(net_cfg, dict):
                    continue
                ip4 = _normalize_ip(net_cfg.get("IPAddress"))
                ip6 = _normalize_ip(net_cfg.get("GlobalIPv6Address"))
                if ip4:
                    ips.append(ip4)
                    networks[net_name] = ip4
                elif ip6:
                    ips.append(ip6)
                    networks[net_name] = ip6
                else:
                    networks[net_name] = ""

            # Fetch State.Pid via inspect so we can map /proc/{pid}/ns/mnt
            pid = 0
            mnt_ns = ""
            try:
                insp = self.docker_client.get_json(f"/containers/{cid}/json", timeout=3.0)
                pid = int(((insp or {}).get("State") or {}).get("Pid") or 0)
            except Exception:
                pid = self._pid_by_cid.get(cid, 0)

            if pid > 0:
                new_pid_by_cid[cid] = pid
                mnt_ns = self._read_mnt_ns(pid)

            info = ContainerInfo(
                id=cid[:12],
                name=cname,
                network_mode=net_mode,
                ips=ips,
                networks=networks,
                pid=pid,
                mnt_ns=mnt_ns,
            )
            containers.append(info)
            for ip in ips:
                bridge_ip_map[ip] = info
            if mnt_ns and mnt_ns != self._host_mnt_ns:
                mnt_ns_map[mnt_ns] = info

        with self._index_lock:
            self._containers = containers
            self._bridge_ip_map = bridge_ip_map
            self._mnt_ns_map = mnt_ns_map
            self._pid_by_cid = new_pid_by_cid

        return len(containers)

    def set_container_index_for_test(
        self,
        bridge_ip_map: dict[str, ContainerInfo] | None = None,
        mnt_ns_map: dict[str, ContainerInfo] | None = None,
    ) -> None:
        with self._index_lock:
            if bridge_ip_map is not None:
                self._bridge_ip_map = dict(bridge_ip_map)
            if mnt_ns_map is not None:
                self._mnt_ns_map = dict(mnt_ns_map)

    # ---------------- Conntrack Ingestion ----------------

    def ingest_conntrack_entry(self, entry: ConntrackEntry, now: float | None = None) -> bool:
        """Record a NATed bridge container connection in bridge_cache."""
        with self._index_lock:
            cinfo = self._bridge_ip_map.get(entry.orig.src_ip)
        if cinfo is None:
            return False

        # Verify NAT occurred (either reply.dst_ip == HOST_IP or src IP changed across NAT)
        reply_ip = entry.reply.dst_ip
        if self.host_ip:
            if reply_ip != self.host_ip and entry.orig.src_ip == reply_ip:
                return False
        else:
            if entry.orig.src_ip == reply_ip:
                return False

        ts = time.monotonic() if now is None else now
        record = {
            "host": self.host_label,
            "container": cinfo.name,
            "mode": "bridge",
            "ts": ts,
        }
        proto = entry.orig.proto
        # Primary 5-tuple key + fast 3-tuple fallback key
        key5 = (proto, reply_ip, entry.reply.dst_port, entry.orig.dst_ip, entry.orig.dst_port)
        key3 = (proto, reply_ip, entry.reply.dst_port)
        self.bridge_cache.set(key5, record, now=ts)
        self.bridge_cache.set(key3, record, now=ts)
        return True

    def dump_conntrack_once(self) -> int:
        """Perform a single ctnetlink table dump, falling back to /proc/net/nf_conntrack."""
        try:
            count = self._dump_via_ctnetlink()
            self._ctnetlink_ok = True
            self._conntrack_source = "ctnetlink"
            self._last_ct_error = None
            return count
        except Exception as exc:
            self._last_ct_error = f"ctnetlink dump: {exc}"
            logger.debug("ctnetlink dump failed, trying /proc/net/nf_conntrack: %s", exc)

        # Fallback: /proc/net/nf_conntrack
        try:
            with open("/proc/net/nf_conntrack", "r", encoding="utf-8", errors="ignore") as f:
                text = f.read()
            entries = parse_proc_nf_conntrack(text)
            matched = 0
            now = time.monotonic()
            for e in entries:
                if self.ingest_conntrack_entry(e, now=now):
                    matched += 1
            self._conntrack_source = "proc_nf_conntrack"
            self._last_ct_error = None
            return matched
        except Exception as exc2:
            self._conntrack_source = "unavailable"
            self._last_ct_error = f"{self._last_ct_error}; proc: {exc2}"
            return 0

    def _dump_via_ctnetlink(self) -> int:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        try:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
            except OSError:
                pass
            sock.bind((0, 0))
            sock.settimeout(3.0)
            sock.send(build_ct_dump_request(seq=1, family=socket.AF_INET))

            matched = 0
            now = time.monotonic()
            while True:
                data = sock.recv(65536)
                entries, saw_done, err_code = parse_ctnetlink_messages(data)
                if err_code is not None and err_code != 0:
                    raise OSError(-err_code, os.strerror(-err_code) if err_code < 0 else str(err_code))
                for e in entries:
                    if self.ingest_conntrack_entry(e, now=now):
                        matched += 1
                if saw_done:
                    break
            return matched
        finally:
            sock.close()

    def _ctnetlink_event_loop(self) -> None:
        """Subscribe to real-time NFNLGRP_CONNTRACK_NEW multicast events."""
        while not self._stop_event.is_set():
            sock: socket.socket | None = None
            try:
                sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
                except OSError:
                    pass
                sock.bind((0, NFNLGRP_CONNTRACK_NEW))
                sock.settimeout(1.0)
                self._ctnetlink_ok = True
                self._conntrack_source = "ctnetlink"
                logger.info("Subscribed to ctnetlink NFNLGRP_CONNTRACK_NEW events")

                while not self._stop_event.is_set():
                    try:
                        data = sock.recv(65536)
                    except socket.timeout:
                        continue
                    except OSError as exc:
                        if exc.errno == errno.ENOBUFS:
                            # Socket receive queue overflowed under heavy burst; trigger quick resync
                            logger.debug("ctnetlink ENOBUFS, running quick resync dump")
                            self.dump_conntrack_once()
                            continue
                        raise
                    entries, _done, _err = parse_ctnetlink_messages(data)
                    if entries:
                        self._ctnetlink_events += len(entries)
                        now = time.monotonic()
                        for e in entries:
                            self.ingest_conntrack_entry(e, now=now)
            except Exception as exc:
                self._last_ct_error = f"ctnetlink event loop: {exc}"
                logger.warning("ctnetlink multicast listener unavailable (%s); relying on periodic resync", exc)
                self._stop_event.wait(10.0)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def _resync_loop(self) -> None:
        """Periodic container index refresh + conntrack table resync + TTL prune."""
        last_docker = time.monotonic()
        last_ct = time.monotonic()
        while not self._stop_event.wait(1.0):
            now = time.monotonic()
            if (now - last_docker) >= self.docker_refresh_sec:
                self.refresh_containers()
                last_docker = now
            if (now - last_ct) >= self.ct_resync_sec:
                self.dump_conntrack_once()
                self.bridge_cache.prune(now)
                self.host_cache.prune(now)
                last_ct = now

    def start(self) -> None:
        self.refresh_containers()
        self.dump_conntrack_once()
        t_ev = threading.Thread(target=self._ctnetlink_event_loop, name="ctnetlink-events", daemon=True)
        t_sync = threading.Thread(target=self._resync_loop, name="periodic-resync", daemon=True)
        self._threads = [t_ev, t_sync]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop_event.set()
        for t in self._threads:
            t.join(timeout=2.0)

    # ---------------- Host-Network On-Demand `ss` + `mnt_ns` ----------------

    def ingest_ss_output(self, ss_text: str, now: float | None = None) -> int:
        """Parse `ss -tunapH` output and attribute matching host-network sockets via /proc/{pid}/ns/mnt."""
        rows = parse_ss_output(ss_text)
        ts = time.monotonic() if now is None else now
        pid_ns_cache: dict[int, str] = {}
        matched = 0

        with self._index_lock:
            mnt_ns_map = dict(self._mnt_ns_map)

        if not mnt_ns_map:
            return 0

        for proto, local_ip, local_port, pids in rows:
            cinfo: ContainerInfo | None = None
            for pid in pids:
                if pid not in pid_ns_cache:
                    pid_ns_cache[pid] = self._read_mnt_ns(pid)
                ns = pid_ns_cache[pid]
                if ns and ns in mnt_ns_map:
                    cinfo = mnt_ns_map[ns]
                    break
            if cinfo is None:
                continue

            rec = {
                "host": self.host_label,
                "container": cinfo.name,
                "mode": "host",
                "ts": ts,
            }
            self.host_cache.set((proto, local_ip, local_port), rec, now=ts)
            if self.host_ip and local_ip in ("0.0.0.0", "::", "*", self.host_ip):
                self.host_cache.set((proto, self.host_ip, local_port), rec, now=ts)
            matched += 1

        return matched

    def refresh_host_cache_if_allowed(self) -> int:
        """Run `ss -tunapH` at most once per ss_min_interval_sec."""
        with self._ss_lock:
            now = time.monotonic()
            if (now - self._last_ss_ts) < self.ss_min_interval_sec:
                return 0
            self._last_ss_ts = now
            try:
                proc = subprocess.run(
                    ["ss", "-tunapH"],
                    capture_output=True,
                    text=True,
                    timeout=3.0,
                    check=False,
                )
                if proc.returncode != 0 and not proc.stdout:
                    return 0
                return self.ingest_ss_output(proc.stdout, now=time.monotonic())
            except Exception as exc:
                logger.debug("ss host attribution scan failed: %s", exc)
                return 0

    # ---------------- Resolve API Logic ----------------

    def _lookup_cached(
        self,
        proto: str,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        now: float,
    ) -> dict[str, Any] | None:
        # 1. Exact 5-tuple bridge NAT match
        if dst_ip and dst_port > 0:
            hit = self.bridge_cache.get((proto, src_ip, src_port, dst_ip, dst_port), now=now)
            if hit:
                return {"host": hit["host"], "container": hit["container"], "mode": hit["mode"]}
        # 2. Fast 3-tuple bridge NAT fallback match
        hit = self.bridge_cache.get((proto, src_ip, src_port), now=now)
        if hit:
            return {"host": hit["host"], "container": hit["container"], "mode": hit["mode"]}
        # 3. Direct container IP match (e.g. macvlan / br0 container queried directly)
        with self._index_lock:
            direct_c = self._bridge_ip_map.get(src_ip)
        if direct_c is not None and src_ip != self.host_ip:
            return {"host": self.host_label, "container": direct_c.name, "mode": direct_c.network_mode or "macvlan"}
        # 4. Cached host-network container match
        hit = self.host_cache.get((proto, src_ip, src_port), now=now)
        if hit:
            return {"host": hit["host"], "container": hit["container"], "mode": hit["mode"]}
        return None

    def resolve_connections(self, connections: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
        now = time.monotonic()
        results: dict[str, dict[str, str]] = {}
        misses: list[tuple[str, str, str, int, str, int]] = []

        for item in connections:
            if not isinstance(item, dict):
                continue
            key = str(item.get("key") or "")
            if not key:
                continue
            proto = _normalize_proto(item.get("proto") or "tcp")
            src_ip = _normalize_ip(item.get("src_ip"))
            dst_ip = _normalize_ip(item.get("dst_ip"))
            try:
                src_port = int(item.get("src_port") or 0)
            except (ValueError, TypeError):
                src_port = 0
            try:
                dst_port = int(item.get("dst_port") or 0)
            except (ValueError, TypeError):
                dst_port = 0
            if not proto or not src_ip or src_port <= 0:
                continue

            found = self._lookup_cached(proto, src_ip, src_port, dst_ip, dst_port, now)
            if found:
                results[key] = found
            elif not self.host_ip or src_ip == self.host_ip:
                misses.append((key, proto, src_ip, src_port, dst_ip, dst_port))

        # On-demand rate-limited `ss` scan ONLY when bridge/host caches missed
        if misses:
            scanned = self.refresh_host_cache_if_allowed()
            if scanned > 0:
                now2 = time.monotonic()
                for key, proto, src_ip, src_port, _dst_ip, _dst_port in misses:
                    hit = self.host_cache.get((proto, src_ip, src_port), now=now2)
                    if hit:
                        results[key] = {"host": hit["host"], "container": hit["container"], "mode": hit["mode"]}

        return results

    def get_health(self) -> dict[str, Any]:
        with self._index_lock:
            containers_count = len(self._containers)
            bridge_ips_count = len(self._bridge_ip_map)
            mnt_ns_count = len(self._mnt_ns_map)
        return {
            "status": "ok",
            "host_label": self.host_label,
            "host_ip": self.host_ip,
            "containers_count": containers_count,
            "bridge_ips_count": bridge_ips_count,
            "mnt_ns_count": mnt_ns_count,
            "bridge_cache_size": self.bridge_cache.size(),
            "host_cache_size": self.host_cache.size(),
            "ctnetlink_ok": self._ctnetlink_ok,
            "ctnetlink_events": self._ctnetlink_events,
            "conntrack_source": self._conntrack_source,
        }

    def get_containers(self) -> dict[str, Any]:
        with self._index_lock:
            items = [
                {
                    "id": c.id,
                    "name": c.name,
                    "network_mode": c.network_mode,
                    "ips": list(c.ips),
                    "networks": dict(c.networks),
                    "has_mnt_ns": bool(c.mnt_ns),
                }
                for c in self._containers
            ]
        return {
            "host_label": self.host_label,
            "host_ip": self.host_ip,
            "containers": items,
        }


# ---------------------------------------------------------------------------
# HTTP Server
# ---------------------------------------------------------------------------


def make_http_server(agent: ConnAgent, host: str = "0.0.0.0", port: int = 9105) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("%s - " + format, self.address_string(), *args)

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/health":
                self._send_json(200, agent.get_health())
                return
            if path == "/containers":
                self._send_json(200, agent.get_containers())
                return
            self._send_json(404, {"detail": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/resolve":
                self._send_json(404, {"detail": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._send_json(400, {"detail": "invalid content-length"})
                return
            if length <= 0 or length > 4 * 1024 * 1024:
                self._send_json(400, {"detail": "invalid request body size"})
                return
            try:
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"detail": "invalid json"})
                return
            conns = data.get("connections") if isinstance(data, dict) else None
            if not isinstance(conns, list):
                self._send_json(400, {"detail": "missing connections list"})
                return
            results = agent.resolve_connections(conns)
            self._send_json(200, {"results": results})

    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    host_label = os.environ.get("HOST_LABEL", "").strip() or socket.gethostname()
    host_ip = os.environ.get("HOST_IP", "").strip()
    listen_port = int(os.environ.get("LISTEN_PORT", "9105"))
    docker_sock = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock").strip()

    agent = ConnAgent(
        host_label=host_label,
        host_ip=host_ip,
        docker_sock=docker_sock,
    )
    agent.start()
    server = make_http_server(agent, host="0.0.0.0", port=listen_port)
    logger.info(
        "conn-agent listening on 0.0.0.0:%d (host_label=%s, host_ip=%s, containers=%d)",
        listen_port,
        agent.host_label,
        agent.host_ip,
        agent.get_health()["containers_count"],
    )

    def _shutdown(_signum: int, _frame: Any) -> None:
        logger.info("Shutting down conn-agent...")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    try:
        server.serve_forever()
    finally:
        agent.stop()
        server.server_close()


if __name__ == "__main__":
    main()
