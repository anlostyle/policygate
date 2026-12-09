"""GatewayDriver abstraction for decoupling PolicyGate control plane from gateway transport.

Phase 1 provides:
- `LegacySSHDriver` (default, `GATEWAY_DRIVER=legacy_ssh`): wraps Clash/sing-box/Mihomo HTTP & WS API
  plus optional SSH operations (remote `sing-box check`, service reload, failover logs, read-only PBR probe).
- `NativeAgentDriver` (`GATEWAY_DRIVER=native_agent`): Phase 2 contract/stub for the containerized
  `gateway-ctl` control daemon over Unix domain socket or internal HTTP API.
"""
from __future__ import annotations

import inspect
import json
import logging
import re
import subprocess
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import websockets

from .config import Settings
from .runtime_settings import DEFAULT_GATEWAY_LOCAL_CHECK_URL, DEFAULT_GATEWAY_RELOAD_CMD, parse_router_ssh

logger = logging.getLogger("policy-panel.gateway")

# In-memory 15s cache for router SSH failover logs (keyed by router_ssh target)
_FAILOVER_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_FAILOVER_TTL_SEC = 15.0

_LOGREAD_LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+"
    r"(?P<facility>\S+)\s+(?P<tag>[^:]+):\s*(?P<msg>.*)$"
)


def sanitize_secret(exc: Exception | str, secret: str = "") -> str:
    msg = str(exc) if isinstance(exc, Exception) else str(exc or "")
    if not msg and isinstance(exc, Exception):
        msg = exc.__class__.__name__
    if secret:
        msg = msg.replace(secret, "***")
    return msg


def redact_secrets(value: Exception | str, *secrets: str) -> str:
    msg = sanitize_secret(value)
    for sec in secrets:
        if sec:
            msg = msg.replace(sec, "***")
    return msg


_DNS_CANDIDATE_PORTS = frozenset({53, 1053, 5353, 7874})

_REMOTE_OVERLAY_PROBE_CMD = (
    "_pg_find_cfg() { "
    "(ps w 2>/dev/null || ps aux 2>/dev/null) | while IFS= read -r ln; do "
    "case \"$ln\" in *POLICYGATE_CFG_PATH*) continue ;; *sing-box*) : ;; *) continue ;; esac; "
    "set -- junk $ln; shift; prev=''; cpath=''; dpath=''; has_sb=0; "
    "for tok in \"$@\"; do "
    "case \"$tok\" in sing-box|*/sing-box) has_sb=1 ;; esac; "
    "case \"$prev\" in -c|--config) cpath=\"$tok\" ;; -D|--directory) dpath=\"$tok\" ;; esac; "
    "case \"$tok\" in --config=*) cpath=\"${tok#--config=}\" ;; -c=*) cpath=\"${tok#-c=}\" ;; "
    "--directory=*) dpath=\"${tok#--directory=}\" ;; -D=*) dpath=\"${tok#-D=}\" ;; esac; "
    "prev=\"$tok\"; done; "
    "if [ \"$has_sb\" -eq 1 ]; then "
    "if [ -n \"$cpath\" ] && [ -r \"$cpath\" ]; then printf '%s\\n' \"$cpath\"; break; fi; "
    "if [ -n \"$dpath\" ] && [ -r \"$dpath/config.json\" ]; then printf '%s\\n' \"$dpath/config.json\"; break; fi; "
    "fi; done; "
    "}; "
    "CFG=$(_pg_find_cfg); "
    "if [ -z \"$CFG\" ]; then "
    "for p in /etc/momo/run/config.json /var/lib/sing-box/config.json /etc/sing-box/config.json /etc/homeproxy/sing-box-c.json; do "
    "if [ -r \"$p\" ]; then CFG=\"$p\"; break; fi; done; fi; "
    "if [ -n \"$CFG\" ] && [ -r \"$CFG\" ]; then printf 'POLICYGATE_CFG_PATH=%s\\n' \"$CFG\"; head -c 524288 \"$CFG\"; "
    "else printf 'POLICYGATE_CFG_MISSING\\n'; fi"
)


def overlay_detect_error(error: str, *, config_path: str | None = None) -> dict[str, Any]:
    return {
        "ok": False,
        "config_path": config_path,
        "preset": None,
        "tproxy_port": None,
        "dns_port": None,
        "mixed_port": None,
        "clash_api_listen": None,
        "clash_api_secret_set": False,
        "cache_file_path": None,
        "error": error,
    }


def _valid_listen_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 1 <= value <= 65535:
        return value
    if isinstance(value, str) and value.strip().isdigit():
        port = int(value.strip())
        if 1 <= port <= 65535:
            return port
    return None


def parse_singbox_config_overlay(raw_json: str, config_path: str = "") -> dict[str, Any]:
    """Parse a sing-box JSON config string and extract ONLY non-secret overlay parameters."""
    cleaned_path = (config_path or "").strip() or None
    try:
        doc = json.loads(raw_json)
    except Exception:
        return overlay_detect_error(
            "远端配置文件不是有效的 JSON（可能超过 512KB 截断或格式有误）",
            config_path=cleaned_path,
        )
    if not isinstance(doc, dict):
        return overlay_detect_error("远端配置文件根节点不是 JSON 对象", config_path=cleaned_path)

    inbounds = doc.get("inbounds") if isinstance(doc.get("inbounds"), list) else []
    tproxy_port: int | None = None
    dns_tagged_port: int | None = None
    dns_wellknown_port: int | None = None
    dns_first_direct_port: int | None = None
    mixed_port: int | None = None
    socks_port: int | None = None
    http_port: int | None = None

    for ib in inbounds:
        if not isinstance(ib, dict):
            continue
        itype = str(ib.get("type") or "").strip().lower()
        itag = str(ib.get("tag") or "").strip().lower()
        port = _valid_listen_port(ib.get("listen_port"))
        if port is None:
            continue
        if itype == "tproxy" and tproxy_port is None:
            tproxy_port = port
        elif itype == "direct":
            if dns_first_direct_port is None:
                dns_first_direct_port = port
            if "dns" in itag and dns_tagged_port is None:
                dns_tagged_port = port
            if port in _DNS_CANDIDATE_PORTS and dns_wellknown_port is None:
                dns_wellknown_port = port
        elif itype == "mixed" and mixed_port is None:
            mixed_port = port
        elif itype == "socks" and socks_port is None:
            socks_port = port
        elif itype == "http" and http_port is None:
            http_port = port

    dns_port = dns_tagged_port or dns_wellknown_port or dns_first_direct_port
    effective_mixed_port = mixed_port or socks_port or http_port

    exp = doc.get("experimental") if isinstance(doc.get("experimental"), dict) else {}
    capi = exp.get("clash_api") if isinstance(exp.get("clash_api"), dict) else {}
    cfile = exp.get("cache_file") if isinstance(exp.get("cache_file"), dict) else {}

    clash_api_listen = str(capi.get("external_controller") or "").strip() or None
    clash_api_secret_set = bool(str(capi.get("secret") or "").strip())
    cache_file_path = str(cfile.get("path") or "").strip() or None

    if all(
        v is None
        for v in (tproxy_port, dns_port, effective_mixed_port, clash_api_listen, cache_file_path)
    ):
        return overlay_detect_error(
            f"已读取 {cleaned_path or '远端配置'}，但未发现 sing-box 入站端口或 Clash API 参数",
            config_path=cleaned_path,
        )

    cfg_lower = (cleaned_path or "").lower()
    cache_lower = (cache_file_path or "").lower()
    if "/momo/" in cfg_lower or "/momo/" in cache_lower:
        preset = "openwrt_momo"
    elif (
        "/var/lib/sing-box" in cfg_lower
        or "/etc/sing-box" in cfg_lower
        or "/var/lib/sing-box" in cache_lower
        or "/etc/sing-box" in cache_lower
    ):
        preset = "linux_singbox"
    else:
        preset = "custom"

    return {
        "ok": True,
        "config_path": cleaned_path,
        "preset": preset,
        "tproxy_port": tproxy_port,
        "dns_port": dns_port,
        "mixed_port": effective_mixed_port,
        "clash_api_listen": clash_api_listen,
        "clash_api_secret_set": clash_api_secret_set,
        "cache_file_path": cache_file_path,
        "error": None,
    }


def http_to_ws_url(base_http_url: str, path: str, query_string: str = "") -> str:
    base = (base_http_url or "").strip().rstrip("/")
    if base.startswith("https://"):
        ws_base = "wss://" + base[len("https://"):]
    elif base.startswith("http://"):
        ws_base = "ws://" + base[len("http://"):]
    elif base.startswith(("ws://", "wss://")):
        ws_base = base
    else:
        ws_base = "ws://" + base
    cleaned_path = path.lstrip("/")
    url = f"{ws_base}/{cleaned_path}" if cleaned_path else ws_base
    if query_string:
        url = f"{url}?{query_string}"
    return url


def ws_connect_kwargs(headers: dict[str, str]) -> dict[str, Any]:
    """Build websockets.connect kwargs compatible with websockets 12..17+."""
    kwargs: dict[str, Any] = {
        "open_timeout": 8,
        "close_timeout": 2,
        "max_size": 16 * 1024 * 1024,
    }
    sig = inspect.signature(websockets.connect)
    if "proxy" in sig.parameters:
        kwargs["proxy"] = None
    if headers:
        if "additional_headers" in sig.parameters:
            kwargs["additional_headers"] = headers
        else:
            kwargs["extra_headers"] = headers
    return kwargs


def parse_failover_log_line(raw_line: str) -> dict[str, Any] | None:
    line = raw_line.strip()
    if not line:
        return None
    m = _LOGREAD_LINE_RE.match(line)
    if m:
        ts = m.group("ts")
        msg = m.group("msg").strip()
    else:
        ts = ""
        msg = line

    lower = msg.lower()
    if "node up:" in lower or " up:" in lower:
        level = "up"
    elif "node down" in lower or "no healthy" in lower or " down:" in lower:
        level = "down"
    elif "->" in msg and ("group " in lower or "switch" in lower):
        level = "switch"
    else:
        level = "info"

    return {
        "timestamp": ts,
        "level": level,
        "message": msg,
        "raw": line,
    }


def extract_clash_secret_from_store(store: Any) -> str:
    """Read optional experimental.clash_api.secret from sing-box overlay in SECRETS_DIR."""
    if store is None:
        return ""
    try:
        overlay = store.load_singbox_overlay() or {}
        if isinstance(overlay, dict):
            exp = overlay.get("experimental") or {}
            if isinstance(exp, dict):
                capi = exp.get("clash_api") or {}
                if isinstance(capi, dict):
                    return str(capi.get("secret") or "").strip()
    except Exception:
        pass
    return ""


class GatewayDriver(ABC):
    """Abstract base class encapsulating gateway Clash/sing-box/Mihomo API & host control operations."""

    driver_name: str = "abstract"

    def __init__(self, base_url: str, store: Any = None, runtime_settings: Any = None) -> None:
        self._base_url = (base_url or "").strip().rstrip("/")
        self.store = store
        self.runtime_settings = runtime_settings

    @property
    def base_url(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_api_url()
        return self._base_url

    @base_url.setter
    def base_url(self, value: str) -> None:
        self._base_url = (value or "").strip().rstrip("/")

    @property
    def deployment_mode(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.deployment_mode()
        return "pbr_router"

    @property
    def ws_base_url(self) -> str:
        return http_to_ws_url(self.base_url, "") if self.base_url else ""

    @property
    def ssh_available(self) -> bool:
        return False

    def metadata(self) -> dict[str, Any]:
        """Return safe, non-sensitive gateway metadata for API & UI consumption."""
        return {
            "driver_name": self.driver_name,
            "deployment_mode": self.deployment_mode,
            "base_url": self.base_url,
            "ws_base_url": self.ws_base_url,
            "ssh_available": self.ssh_available,
        }

    def get_clash_secret(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_api_secret()
        return extract_clash_secret_from_store(self.store)

    def get_clash_headers(self, secret: str | None = None) -> dict[str, str]:
        sec = self.get_clash_secret() if secret is None else secret
        return {"Authorization": f"Bearer {sec}"} if sec else {}

    def build_http_url(self, subpath: str, query_string: str = "") -> str:
        cleaned = subpath.lstrip("/")
        url = f"{self.base_url}/{cleaned}" if cleaned else self.base_url
        if query_string:
            url = f"{url}?{query_string}"
        return url

    def build_ws_url(self, stream_path: str, query_string: str = "") -> str:
        return http_to_ws_url(self.base_url, stream_path, query_string)

    def get_ws_connect_kwargs(self, secret: str | None = None) -> dict[str, Any]:
        return ws_connect_kwargs(self.get_clash_headers(secret=secret))

    async def _get_json(
        self,
        subpath: str,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        headers = self.get_clash_headers()
        url = self.build_http_url(subpath)
        if client is not None:
            resp = await client.get(url, headers=headers)
        else:
            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as owned:
                resp = await owned.get(url, headers=headers)
        if resp.status_code >= 400:
            raise RuntimeError(f"Gateway /{subpath.lstrip('/')} returned HTTP {resp.status_code}")
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def get_version(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        return await self._get_json("version", client=client, timeout=timeout)

    async def get_proxies(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        return await self._get_json("proxies", client=client, timeout=timeout)

    async def get_connections(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 5.0,
    ) -> dict[str, Any]:
        return await self._get_json("connections", client=client, timeout=timeout)

    async def test_proxy_delay(
        self,
        name: str,
        *,
        url: str = "http://www.gstatic.com/generate_204",
        timeout_ms: int = 5000,
        client: httpx.AsyncClient | None = None,
    ) -> dict[str, Any]:
        secret = self.get_clash_secret()
        headers = self.get_clash_headers(secret=secret)
        encoded = quote(name, safe="")
        qs = urlencode({"url": url, "timeout": timeout_ms})
        target = self.build_http_url(f"proxies/{encoded}/delay", qs)
        http_timeout = max(3.0, (timeout_ms / 1000.0) + 2.5)

        async def _do(c: httpx.AsyncClient) -> dict[str, Any]:
            try:
                resp = await c.get(target, headers=headers)
                if resp.status_code == 200:
                    data = resp.json()
                    delay = data.get("delay") if isinstance(data, dict) else None
                    if isinstance(delay, (int, float)) and delay > 0:
                        return {"delay_ms": int(delay)}
                    return {"delay_ms": None, "error": "timeout"}
                try:
                    err_data = resp.json()
                    err_msg = str(err_data.get("message") or f"HTTP {resp.status_code}")
                except Exception:
                    err_msg = f"HTTP {resp.status_code}"
                return {"delay_ms": None, "error": err_msg}
            except Exception as exc:
                return {"delay_ms": None, "error": sanitize_secret(exc, secret)}

        if client is not None:
            return await _do(client)
        async with httpx.AsyncClient(timeout=http_timeout, trust_env=False) as owned:
            return await _do(owned)

    @abstractmethod
    def validate_remote_config(self, singbox_json: str) -> tuple[str, str]:
        """Non-destructively validate sing-box JSON on the remote gateway.

        Returns `(status, detail)` where `status` is one of `"ok"`, `"skipped"`, `"error"`.
        """

    @abstractmethod
    def reload_gateway(self) -> tuple[bool, str]:
        """Reload proxy service on the gateway and wait for API readiness.

        Returns `(ok, detail)`.
        """

    @abstractmethod
    def get_failover_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        """Retrieve recent failover/gateway health logs (newest first)."""

    @abstractmethod
    def probe_pbr_return(self) -> dict[str, Any]:
        """Non-destructive read-only probe of symmetric PBR return / nftables `pbr_return` / `ip rule`."""


class LegacySSHDriver(GatewayDriver):
    """GatewayDriver using Clash HTTP/WS API + optional SSH control channel."""

    driver_name = "legacy_ssh"

    def __init__(
        self,
        base_url: str,
        *,
        router_ssh: str = "",
        store: Any = None,
        pbr_probe_enabled: bool = True,
        reload_cmd: str = DEFAULT_GATEWAY_RELOAD_CMD,
        local_check_url: str = DEFAULT_GATEWAY_LOCAL_CHECK_URL,
        runtime_settings: Any = None,
        secrets_dir: Path | None = None,
    ) -> None:
        super().__init__(base_url=base_url, store=store, runtime_settings=runtime_settings)
        self._router_ssh = (router_ssh or "").strip()
        self._pbr_probe_enabled = bool(pbr_probe_enabled)
        self._reload_cmd = (reload_cmd or DEFAULT_GATEWAY_RELOAD_CMD).strip()
        self._local_check_url = (local_check_url or DEFAULT_GATEWAY_LOCAL_CHECK_URL).strip()
        self._secrets_dir = Path(secrets_dir).resolve() if secrets_dir is not None else None

    @property
    def secrets_dir(self) -> Path | None:
        if self.runtime_settings is not None:
            return self.runtime_settings.secrets_dir
        if self._secrets_dir is not None:
            return self._secrets_dir
        if self.store is not None and getattr(self.store, "secrets_dir", None):
            return Path(self.store.secrets_dir).resolve()
        return None

    @property
    def router_ssh(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.router_ssh()
        return self._router_ssh

    @router_ssh.setter
    def router_ssh(self, value: str) -> None:
        self._router_ssh = (value or "").strip()

    @property
    def reload_cmd(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_reload_cmd()
        return self._reload_cmd

    @property
    def local_check_url(self) -> str:
        if self.runtime_settings is not None:
            return self.runtime_settings.gateway_local_check_url()
        return self._local_check_url

    @property
    def pbr_probe_enabled(self) -> bool:
        if self.runtime_settings is not None:
            return self.runtime_settings.effective_diag_pbr_probe_enabled()
        return self._pbr_probe_enabled

    @property
    def ssh_available(self) -> bool:
        return bool(self.router_ssh) and self.deployment_mode != "client_only"

    def metadata(self) -> dict[str, Any]:
        base = super().metadata()
        base["pbr_probe_enabled"] = bool(self.ssh_available and self.pbr_probe_enabled)
        return base

    def build_ssh_cmd(
        self,
        remote_cmd: str,
        *,
        connect_timeout: int = 5,
        target_override: str | None = None,
    ) -> list[str]:
        """Build safe OpenSSH argv preferring managed SECRETS_DIR/ssh key & known_hosts with /root/.ssh fallback."""
        raw_target = (self.router_ssh if target_override is None else target_override).strip()
        dest, port = parse_router_ssh(raw_target)
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
        ]
        if port is not None:
            cmd.extend(["-p", str(port)])

        sdir = self.secrets_dir
        if sdir is not None:
            managed_key = sdir / "ssh" / "id_ed25519"
            if managed_key.is_file():
                cmd.extend(["-i", str(managed_key), "-o", "IdentitiesOnly=yes"])
            managed_kh = sdir / "ssh" / "known_hosts"
            if managed_kh.is_file():
                kh_paths = [str(managed_kh)]
                legacy_kh = Path("/root/.ssh/known_hosts")
                if legacy_kh.is_file():
                    kh_paths.append(str(legacy_kh))
                cmd.extend(["-o", f"UserKnownHostsFile={' '.join(kh_paths)}"])

        cmd.extend([dest, remote_cmd])
        return cmd

    def validate_remote_config(self, singbox_json: str) -> tuple[str, str]:
        if self.deployment_mode == "client_only":
            return "skipped", "当前为纯客户端订阅模式，跳过远端网关 sing-box 校验"
        target = self.router_ssh
        if not target:
            return "skipped", "未配置网关 SSH，跳过远端网关 sing-box 校验"
        try:
            proc = subprocess.run(
                self.build_ssh_cmd(
                    "umask 077; cat > /tmp/pp-singbox-check.json; sing-box check -c /tmp/pp-singbox-check.json; rc=$?; rm -f /tmp/pp-singbox-check.json; exit $rc",
                    connect_timeout=5,
                    target_override=target,
                ),
                input=singbox_json,
                capture_output=True,
                text=True,
                timeout=25,
            )
            if proc.returncode == 0:
                return "ok", f"路由器 {target} sing-box check 通过"
            return "error", f"路由器 sing-box check 失败: {(proc.stderr or proc.stdout).strip()}"
        except Exception as exc:
            return "error", f"路由器 SSH 校验失败（{exc}）"

    def reload_gateway(self) -> tuple[bool, str]:
        if self.deployment_mode == "client_only":
            return False, "当前为纯客户端订阅模式，跳过网关重载"
        target = self.router_ssh
        if not target:
            return False, "未配置网关 SSH，跳过网关重载"
        try:
            remote_cmd = (
                f"{self.reload_cmd} >/dev/null 2>&1; "
                f"for i in $(seq 1 40); do curl -s -m2 '{self.local_check_url}' >/dev/null && break; sleep 1; done; echo ok"
            )
            proc = subprocess.run(
                self.build_ssh_cmd(remote_cmd, connect_timeout=5, target_override=target),
                capture_output=True,
                text=True,
                timeout=50,
            )
            if proc.returncode == 0:
                return True, "网关服务已重载生效"
            return False, f"网关重载失败: {(proc.stderr or proc.stdout).strip()}"
        except Exception as exc:
            return False, f"网关重载异常: {exc}"

    def get_failover_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        target = self.router_ssh
        if not target or self.deployment_mode == "client_only":
            return []
        now = time.monotonic()
        cached = _FAILOVER_CACHE.get(target)
        if cached and (now - cached[0]) < _FAILOVER_TTL_SEC:
            return cached[1][:limit]

        try:
            proc = subprocess.run(
                self.build_ssh_cmd(
                    f"logread | grep -i failover | tail -n {max(1, min(limit, 200))}",
                    connect_timeout=4,
                    target_override=target,
                ),
                capture_output=True,
                text=True,
                timeout=8,
            )
            if proc.returncode != 0 and not proc.stdout:
                return cached[1][:limit] if cached else []
            parsed: list[dict[str, Any]] = []
            for raw_line in proc.stdout.splitlines():
                entry = parse_failover_log_line(raw_line)
                if entry:
                    parsed.append(entry)
            parsed.reverse()
            _FAILOVER_CACHE[target] = (now, parsed)
            return parsed[:limit]
        except Exception as exc:
            logger.debug("Gateway SSH failover log fetch failed: %s", exc)
            return cached[1][:limit] if cached else []

    def probe_pbr_return(self) -> dict[str, Any]:
        """Strictly read-only SSH probe for nftables `pbr_return` table & `ip rule` policy routing."""
        mode = self.deployment_mode
        if mode == "client_only":
            return {
                "status": "skipped",
                "summary": "当前为纯客户端订阅模式，无需探测网关对称回程（PBR Return）",
                "details": {
                    "driver": self.driver_name,
                    "deployment_mode": mode,
                    "ssh_configured": bool(self.router_ssh),
                    "pbr_probe_enabled": False,
                },
            }
        target = self.router_ssh
        pbr_enabled = self.pbr_probe_enabled
        if not target or not pbr_enabled:
            if not pbr_enabled and mode == "side_router":
                summary = "当前为传统旁路由模式，默认跳过对称回程探测（可在「系统设置」中手动开启）"
            else:
                summary = "未配置网关 SSH 或已关闭对称回程探测，已跳过"
            return {
                "status": "skipped",
                "summary": summary,
                "details": {
                    "driver": self.driver_name,
                    "deployment_mode": mode,
                    "ssh_configured": bool(target),
                    "pbr_probe_enabled": pbr_enabled,
                },
            }

        cmd = (
            "nft list tables 2>/dev/null; "
            "echo '__PBR_TABLE__'; "
            "nft list table inet pbr_return 2>/dev/null | head -n 40; "
            "echo '__IP_RULE__'; "
            "ip rule show 2>/dev/null | head -n 30"
        )
        try:
            proc = subprocess.run(
                self.build_ssh_cmd(cmd, connect_timeout=4, target_override=target),
                capture_output=True,
                text=True,
                timeout=6,
            )
            if proc.returncode != 0 and not proc.stdout.strip():
                err = (proc.stderr or f"SSH exit code {proc.returncode}").strip()
                return {
                    "status": "error",
                    "summary": f"网关 SSH 探测失败：{err}",
                    "details": {"driver": self.driver_name, "error": err},
                }

            stdout = proc.stdout or ""
            tables_raw = ""
            pbr_table_raw = ""
            ip_rule_raw = ""
            if "__PBR_TABLE__" in stdout:
                tables_raw, rest = stdout.split("__PBR_TABLE__", 1)
                if "__IP_RULE__" in rest:
                    pbr_table_raw, ip_rule_raw = rest.split("__IP_RULE__", 1)
                else:
                    pbr_table_raw = rest
            else:
                tables_raw = stdout

            tables = [line.strip() for line in tables_raw.splitlines() if line.strip()]
            pbr_lines = [line.rstrip() for line in pbr_table_raw.splitlines() if line.strip()]
            ip_rules = [line.strip() for line in ip_rule_raw.splitlines() if line.strip()]

            has_pbr_table = any("pbr_return" in t for t in tables) or bool(pbr_lines)
            pbr_ip_rules = [
                r for r in ip_rules
                if any(tok in r.lower() for tok in ("fwmark", "lookup", "from "))
                and "lookup main" not in r.lower()
                and "lookup local" not in r.lower()
                and "lookup default" not in r.lower()
            ]

            details = {
                "driver": self.driver_name,
                "pbr_return_table_present": has_pbr_table,
                "nft_tables_count": len(tables),
                "pbr_table_preview": pbr_lines[:12],
                "policy_ip_rules": pbr_ip_rules[:12],
                "total_ip_rules": len(ip_rules),
            }

            if has_pbr_table and pbr_ip_rules:
                return {
                    "status": "ok",
                    "summary": f"已检测到 nftables pbr_return 表及 {len(pbr_ip_rules)} 条策略路由规则",
                    "details": details,
                }
            if has_pbr_table:
                return {
                    "status": "ok",
                    "summary": "已检测到 nftables pbr_return 表（只读校验正常）",
                    "details": details,
                }
            if pbr_ip_rules:
                return {
                    "status": "warn",
                    "summary": f"检测到 {len(pbr_ip_rules)} 条策略路由规则，但未发现 nftables pbr_return 表",
                    "details": details,
                }
            return {
                "status": "warn",
                "summary": "网关可达，但未检测到 pbr_return 表或策略回程规则",
                "details": details,
            }
        except subprocess.TimeoutExpired:
            return {
                "status": "error",
                "summary": "网关 SSH 对称回程探测超时",
                "details": {"driver": self.driver_name, "error": "SSH timeout"},
            }
        except Exception as exc:
            return {
                "status": "error",
                "summary": f"对称回程探测异常：{exc}",
                "details": {"driver": self.driver_name, "error": str(exc)},
            }

    def probe_singbox_overlay(
        self,
        *,
        target_override: str | None = None,
        timeout: int = 8,
    ) -> dict[str, Any]:
        """Read-only BusyBox-compatible SSH probe for active sing-box ports & cache path."""
        target = (self.router_ssh if target_override is None else target_override).strip()
        if not target:
            return overlay_detect_error("请先配置网关 SSH 地址")

        known_secrets = tuple(
            s for s in (self.get_clash_secret(), extract_clash_secret_from_store(self.store)) if s
        )
        ssh_cmd = self.build_ssh_cmd(
            _REMOTE_OVERLAY_PROBE_CMD,
            connect_timeout=min(6, max(1, timeout)),
            target_override=target,
        )
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return overlay_detect_error(f"SSH 自动探测超时（{timeout} 秒），请检查网关连通性")
        except Exception as exc:
            return overlay_detect_error(f"SSH 探测执行异常：{redact_secrets(exc, *known_secrets)}")

        stdout = proc.stdout or ""
        marker = "POLICYGATE_CFG_PATH="
        if marker in stdout:
            _prefix, after_marker = stdout.split(marker, 1)
            cfg_line, _, raw_json = after_marker.partition("\n")
            cfg_path = cfg_line.strip()
            if raw_json.strip():
                return parse_singbox_config_overlay(raw_json, config_path=cfg_path)
            return overlay_detect_error(
                f"已定位配置文件 {cfg_path or ''}，但未能读取到配置内容",
                config_path=cfg_path or None,
            )

        if "POLICYGATE_CFG_MISSING" in stdout:
            return overlay_detect_error(
                "已在网关执行探测，但未找到运行中的 sing-box 配置文件（已检查常见路径）"
            )

        if proc.returncode != 0:
            err_raw = (proc.stderr or proc.stdout or f"SSH exit code {proc.returncode}").strip()
            err_clean = redact_secrets(err_raw, *known_secrets)
            return overlay_detect_error(f"SSH 探测失败：{err_clean}")

        return overlay_detect_error("未能从网关读取到有效的 sing-box 配置")


class NativeAgentDriver(GatewayDriver):
    """Phase 2 GatewayDriver interface/stub for containerized `gateway-ctl`.

    Planned `gateway-ctl` control API contract (over Unix domain socket `GATEWAY_CTL_SOCKET`
    such as `/run/policygate/gateway-ctl.sock` or internal HTTP `GATEWAY_CTL_URL`):
      - `GET  /v1/health`                 -> daemon readiness & sing-box/Mihomo core metadata
      - `POST /v1/config/check`           -> validate candidate sing-box JSON (`validate_remote_config`)
      - `POST /v1/service/reload`         -> atomic config apply & hot reload (`reload_gateway`)
      - `GET  /v1/logs/failover?limit=N`  -> structured failover events (`get_failover_logs`)
      - `GET  /v1/diagnostics/pbr-return` -> read-only nftables/ip-rule inspection (`probe_pbr_return`)

    Clash HTTP & WebSocket endpoints remain directly accessible via `base_url`.
    """

    driver_name = "native_agent"

    def __init__(
        self,
        base_url: str,
        *,
        control_socket: str = "",
        control_url: str = "",
        store: Any = None,
        runtime_settings: Any = None,
    ) -> None:
        super().__init__(base_url=base_url, store=store, runtime_settings=runtime_settings)
        self.control_socket = (control_socket or "").strip()
        self.control_url = (control_url or "").strip().rstrip("/")

    @property
    def control_endpoint(self) -> str:
        if self.control_socket:
            return f"unix://{self.control_socket}"
        if self.control_url:
            return self.control_url
        return "unix:///run/policygate/gateway-ctl.sock"

    def metadata(self) -> dict[str, Any]:
        base = super().metadata()
        base["control_endpoint"] = self.control_endpoint
        base["phase2_stub"] = True
        return base

    def validate_remote_config(self, singbox_json: str) -> tuple[str, str]:
        raise NotImplementedError(
            f"NativeAgentDriver.validate_remote_config 将在 Phase 2 通过 gateway-ctl ({self.control_endpoint}) "
            "POST /v1/config/check 实现"
        )

    def reload_gateway(self) -> tuple[bool, str]:
        raise NotImplementedError(
            f"NativeAgentDriver.reload_gateway 将在 Phase 2 通过 gateway-ctl ({self.control_endpoint}) "
            "POST /v1/service/reload 实现"
        )

    def get_failover_logs(self, limit: int = 30) -> list[dict[str, Any]]:
        # Non-fatal stub so runtime overview continues working in Phase 2 bring-up
        return []

    def probe_pbr_return(self) -> dict[str, Any]:
        return {
            "status": "skipped",
            "summary": "NativeAgentDriver (gateway-ctl) 对称回程探测将在 Phase 2 接入",
            "details": {
                "driver": self.driver_name,
                "control_endpoint": self.control_endpoint,
                "planned_endpoint": "GET /v1/diagnostics/pbr-return",
            },
        }


def create_gateway_driver(
    settings: Settings,
    store: Any = None,
    runtime_settings: Any = None,
) -> GatewayDriver:
    """Instantiate the configured GatewayDriver from Settings (with optional hot-reloadable RuntimeSettingsStore)."""
    driver_kind = (settings.gateway_driver or "legacy_ssh").strip().lower()
    base_url = runtime_settings.gateway_api_url() if runtime_settings is not None else settings.effective_gateway_api_url()
    if driver_kind == "legacy_ssh":
        return LegacySSHDriver(
            base_url=base_url,
            router_ssh=settings.router_ssh,
            store=store,
            pbr_probe_enabled=settings.diag_pbr_probe_enabled,
            reload_cmd=settings.gateway_reload_cmd,
            local_check_url=settings.gateway_local_check_url,
            runtime_settings=runtime_settings,
            secrets_dir=settings.secrets_dir,
        )
    if driver_kind == "native_agent":
        return NativeAgentDriver(
            base_url=base_url,
            control_socket=settings.gateway_ctl_socket,
            control_url=settings.gateway_ctl_url,
            store=store,
            runtime_settings=runtime_settings,
        )
    raise ValueError(f"Unsupported GATEWAY_DRIVER: {driver_kind!r} (expected 'legacy_ssh' or 'native_agent')")
