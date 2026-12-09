"""PolicyGate Sandbox Mock Services (pure Python 3.12 stdlib, zero pip deps).

Provides four isolated local test services inside the sandbox network:
1. HTTP :8090 — Mock external subscription endpoints (/sub/clash.yaml, /sub/base64.txt,
   /sub/singbox.json), /echo (with optional ?delay_ms=), /generate_204, /health.
2. HTTP :80   — Local /generate_204 and /echo target so gateway delay probes
   (http://www.gstatic.com/generate_204) succeed deterministically offline.
3. UDP  :5353 — Minimal RFC 1035 DNS responder for *.sandbox.test and www.gstatic.com.
4. HTTP :9105 — Mock conn-agent (/health, /containers, /connections, /resolve).
"""
from __future__ import annotations

import base64
import json
import logging
import os
import signal
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s [sandbox-mock] %(message)s",
)
logger = logging.getLogger("sandbox-mock")

MOCK_PROXY_IP = os.environ.get("MOCK_PROXY_IP", "172.28.10.61")
MOCK_SERVICES_IP = os.environ.get("MOCK_SERVICES_IP", "172.28.10.60")
POLICYGATE_IP = os.environ.get("POLICYGATE_IP", "172.28.10.50")

SUB_USERINFO = "upload=10737418240; download=42949672960; total=214748364800; expire=1893456000"

DNS_RECORDS_A: dict[str, str] = {
    "domestic.sandbox.test": "203.0.113.10",
    "overseas.sandbox.test": "198.51.100.20",
    "ai.sandbox.test": "198.51.100.30",
    "media.sandbox.test": "198.51.100.40",
    "echo.sandbox.test": "198.51.100.60",
    "www.gstatic.com": MOCK_SERVICES_IP,
    "mock-proxy.sandbox.local": MOCK_PROXY_IP,
}
DEFAULT_SANDBOX_A = "203.0.113.99"


def build_clash_yaml() -> str:
    return f"""proxies:
  - name: "剩余流量：150 GB"
    type: trojan
    server: {MOCK_PROXY_IP}
    port: 10443
    password: sandbox-banner-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
  - name: "官网：https://example.invalid"
    type: trojan
    server: {MOCK_PROXY_IP}
    port: 10443
    password: sandbox-banner-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
  - name: "🇭🇰 HK-01 Trojan"
    type: trojan
    server: {MOCK_PROXY_IP}
    port: 10443
    password: sandbox-trojan-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
    udp: true
  - name: "🇯🇵 JP-01 SS"
    type: ss
    server: {MOCK_PROXY_IP}
    port: 10838
    cipher: aes-128-gcm
    password: sandbox-ss-pass
    udp: true
  - name: "🇺🇲 US-01 VMess"
    type: vmess
    server: {MOCK_PROXY_IP}
    port: 10086
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    udp: true
  - name: "🇸🇬 SG-01 Trojan"
    type: trojan
    server: {MOCK_PROXY_IP}
    port: 10443
    password: sandbox-trojan-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
    udp: true
  - name: "🇹🇼 TW-01 SS"
    type: ss
    server: {MOCK_PROXY_IP}
    port: 10838
    cipher: aes-128-gcm
    password: sandbox-ss-pass
    udp: true
  - name: "🇭🇰 HK-02 Hysteria2"
    type: hysteria2
    server: {MOCK_PROXY_IP}
    port: 10444
    password: sandbox-hy2-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
    udp: true
  - name: "🇯🇵 JP-02 VLESS"
    type: vless
    server: {MOCK_PROXY_IP}
    port: 10445
    uuid: 22222222-3333-4444-5555-666666666666
    tls: true
    servername: mock-proxy.sandbox.local
    skip-cert-verify: true
    udp: true
  - name: "🇺🇲 US-02 TUIC"
    type: tuic
    server: {MOCK_PROXY_IP}
    port: 10446
    uuid: 33333333-4444-5555-6666-777777777777
    password: sandbox-tuic-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
    congestion-controller: bbr
    udp: true
  - name: "🇸🇬 SG-02 AnyTLS"
    type: anytls
    server: {MOCK_PROXY_IP}
    port: 10447
    password: sandbox-anytls-pass
    sni: mock-proxy.sandbox.local
    skip-cert-verify: true
    udp: true
"""


def build_base64_uris() -> str:
    ss_creds = base64.urlsafe_b64encode(b"aes-128-gcm:sandbox-ss-pass").decode("ascii").rstrip("=")
    vmess_cfg = base64.b64encode(
        json.dumps({
            "v": "2",
            "ps": "🇺🇲 US-01 VMess",
            "add": MOCK_PROXY_IP,
            "port": "10086",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "scy": "auto",
            "net": "tcp",
            "type": "none",
            "tls": "",
        }).encode("utf-8")
    ).decode("ascii")
    uris = [
        f"trojan://sandbox-trojan-pass@{MOCK_PROXY_IP}:10443?sni=mock-proxy.sandbox.local&allowInsecure=1#%F0%9F%87%AD%F0%9F%87%B0%20HK-01%20Trojan",
        f"ss://{ss_creds}@{MOCK_PROXY_IP}:10838#%F0%9F%87%AF%F0%9F%87%B5%20JP-01%20SS",
        f"vmess://{vmess_cfg}",
        f"hy2://sandbox-hy2-pass@{MOCK_PROXY_IP}:10444?sni=mock-proxy.sandbox.local&insecure=1#%F0%9F%87%AD%F0%9F%87%B0%20HK-02%20Hysteria2",
        f"anytls://sandbox-anytls-pass@{MOCK_PROXY_IP}:10447?sni=mock-proxy.sandbox.local&insecure=1#%F0%9F%87%B8%F0%9F%87%AC%20SG-02%20AnyTLS",
    ]
    return base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")


def build_singbox_json() -> str:
    payload = {
        "outbounds": [
            {
                "type": "trojan",
                "tag": "🇭🇰 HK-01 Trojan",
                "server": MOCK_PROXY_IP,
                "server_port": 10443,
                "password": "sandbox-trojan-pass",
                "tls": {
                    "enabled": True,
                    "server_name": "mock-proxy.sandbox.local",
                    "insecure": True,
                },
            },
            {
                "type": "shadowsocks",
                "tag": "🇯🇵 JP-01 SS",
                "server": MOCK_PROXY_IP,
                "server_port": 10838,
                "method": "aes-128-gcm",
                "password": "sandbox-ss-pass",
            },
            {
                "type": "vmess",
                "tag": "🇺🇲 US-01 VMess",
                "server": MOCK_PROXY_IP,
                "server_port": 10086,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "alter_id": 0,
                "security": "auto",
            },
        ]
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# HTTP Servers (:8090 subscription/echo + :80 generate_204 + :9105 conn-agent)
# ---------------------------------------------------------------------------


class SubEchoHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        logger.debug("[http-sub] %s - " + fmt, self.address_string(), *args)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/health":
            self._send_bytes(200, b'{"status":"ok"}', "application/json; charset=utf-8")
            return

        if path in ("/generate_204", "/gen_204"):
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/echo":
            delay_ms_raw = (qs.get("delay_ms") or ["0"])[0]
            try:
                delay_ms = max(0, min(5000, int(delay_ms_raw)))
            except ValueError:
                delay_ms = 0
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
            payload = {
                "ok": True,
                "remote_ip": self.client_address[0],
                "remote_port": self.client_address[1],
                "host": self.headers.get("Host", ""),
                "path": self.path,
            }
            self._send_bytes(
                200,
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                "application/json; charset=utf-8",
            )
            return

        if path == "/sub/clash.yaml":
            self._send_bytes(
                200,
                build_clash_yaml().encode("utf-8"),
                "text/yaml; charset=utf-8",
                {"Subscription-Userinfo": SUB_USERINFO},
            )
            return

        if path == "/sub/base64.txt":
            self._send_bytes(
                200,
                build_base64_uris().encode("utf-8"),
                "text/plain; charset=utf-8",
                {"Subscription-Userinfo": SUB_USERINFO},
            )
            return

        if path == "/sub/singbox.json":
            self._send_bytes(
                200,
                build_singbox_json().encode("utf-8"),
                "application/json; charset=utf-8",
                {"Subscription-Userinfo": SUB_USERINFO},
            )
            return

        if path == "/":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self._send_bytes(404, b'{"detail":"not found"}', "application/json; charset=utf-8")


class MockConnAgentHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        logger.debug("[conn-agent] %s - " + fmt, self.address_string(), *args)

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
            self._send_json(
                200,
                {
                    "status": "ok",
                    "host_label": "sandbox-host",
                    "host_ip": POLICYGATE_IP,
                    "containers_count": 5,
                    "bridge_ips_count": 5,
                    "mnt_ns_count": 5,
                    "bridge_cache_size": 0,
                    "host_cache_size": 0,
                    "ctnetlink_ok": True,
                    "ctnetlink_events": 0,
                    "conntrack_source": "sandbox-mock",
                },
            )
            return
        if path == "/containers":
            self._send_json(
                200,
                {
                    "host_label": "sandbox-host",
                    "host_ip": POLICYGATE_IP,
                    "containers": [
                        {"id": "sandbox-pg01", "name": "sandbox-policygate", "network_mode": "bridge", "ips": [POLICYGATE_IP], "networks": {"sandbox_lan": POLICYGATE_IP}, "has_mnt_ns": True},
                        {"id": "sandbox-gw01", "name": "sandbox-gateway", "network_mode": "bridge", "ips": ["172.28.10.2"], "networks": {"sandbox_lan": "172.28.10.2"}, "has_mnt_ns": True},
                        {"id": "sandbox-ag01", "name": "sandbox-agh", "network_mode": "bridge", "ips": ["172.28.10.3"], "networks": {"sandbox_lan": "172.28.10.3"}, "has_mnt_ns": True},
                        {"id": "sandbox-ms01", "name": "sandbox-mock-services", "network_mode": "bridge", "ips": [MOCK_SERVICES_IP], "networks": {"sandbox_lan": MOCK_SERVICES_IP}, "has_mnt_ns": True},
                        {"id": "sandbox-mp01", "name": "sandbox-mock-proxy", "network_mode": "bridge", "ips": [MOCK_PROXY_IP], "networks": {"sandbox_lan": MOCK_PROXY_IP}, "has_mnt_ns": True},
                    ],
                },
            )
            return
        if path == "/connections":
            self._send_json(200, {"host_label": "sandbox-host", "connections": []})
            return
        self._send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/resolve":
            self._send_json(404, {"detail": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            conns = data.get("connections") if isinstance(data, dict) else []
        except Exception:
            self._send_json(400, {"detail": "invalid json"})
            return
        ip_to_name = {
            POLICYGATE_IP: "sandbox-policygate",
            "172.28.10.88": "sandbox-client",
            "172.28.10.3": "sandbox-agh",
        }
        results: dict[str, dict[str, str]] = {}
        for item in conns if isinstance(conns, list) else []:
            if not isinstance(item, dict):
                continue
            key = str(item.get("key") or "")
            src_ip = str(item.get("src_ip") or "").strip()
            if key and src_ip in ip_to_name:
                results[key] = {
                    "host": "sandbox-host",
                    "container": ip_to_name[src_ip],
                    "mode": "bridge",
                }
        self._send_json(200, {"results": results})


# ---------------------------------------------------------------------------
# Minimal RFC 1035 UDP DNS Server (:5353)
# ---------------------------------------------------------------------------


def _parse_qname(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    n = len(packet)
    while offset < n:
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if (length & 0xC0) == 0xC0:
            offset += 1
            break
        if offset + length > n:
            break
        labels.append(packet[offset : offset + length].decode("ascii", errors="ignore"))
        offset += length
    return ".".join(labels).lower(), offset


def build_dns_response(query: bytes) -> bytes | None:
    if len(query) < 12:
        return None
    txid, req_flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    if qdcount < 1:
        return None

    qname, qend = _parse_qname(query, 12)
    if qend + 4 > len(query):
        return None
    qtype, qclass = struct.unpack("!HH", query[qend : qend + 4])
    question_wire = query[12 : qend + 4]

    rd = req_flags & 0x0100
    resp_flags = 0x8000 | 0x0400 | rd | 0x0080  # QR=1, AA=1, RD=copied, RA=1, RCODE=0

    # Type A (1), Class IN (1)
    if qtype == 1 and qclass == 1:
        ip_str = DNS_RECORDS_A.get(qname)
        if not ip_str:
            if qname.endswith(".sandbox.test") or qname == "sandbox.test":
                ip_str = DEFAULT_SANDBOX_A
            else:
                ip_str = "203.0.113.100"
        rdata = socket.inet_aton(ip_str)
        header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
        # Compression pointer 0xC00C points to QNAME at offset 12
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 30, 4) + rdata
        return header + question_wire + answer

    # Clean NOERROR empty answer for AAAA / other query types
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question_wire


def run_udp_dns(host: str, port: int, stop_event: threading.Event) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.settimeout(0.5)
    logger.info("Mock UDP DNS listening on %s:%d", host, port)
    try:
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp = build_dns_response(data)
            if resp:
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    pass
    finally:
        sock.close()


def main() -> None:
    stop_event = threading.Event()
    ThreadingHTTPServer.allow_reuse_address = True

    srv_sub = ThreadingHTTPServer(("0.0.0.0", 8090), SubEchoHandler)
    srv_http80 = ThreadingHTTPServer(("0.0.0.0", 80), SubEchoHandler)
    srv_agent = ThreadingHTTPServer(("0.0.0.0", 9105), MockConnAgentHandler)

    http_servers = [srv_sub, srv_http80, srv_agent]
    threads = [
        threading.Thread(target=srv_sub.serve_forever, name="http-8090", daemon=True),
        threading.Thread(target=srv_http80.serve_forever, name="http-80", daemon=True),
        threading.Thread(target=srv_agent.serve_forever, name="http-9105", daemon=True),
        threading.Thread(target=run_udp_dns, args=("0.0.0.0", 5353, stop_event), name="udp-5353", daemon=True),
    ]

    tls_cert = "/sandbox-tls/gstatic.crt"
    tls_key = "/sandbox-tls/gstatic.key"
    if os.path.isfile(tls_cert) and os.path.isfile(tls_key):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
        srv_https443 = ThreadingHTTPServer(("0.0.0.0", 443), SubEchoHandler)
        srv_https443.socket = ctx.wrap_socket(srv_https443.socket, server_side=True)
        http_servers.append(srv_https443)
        threads.append(threading.Thread(target=srv_https443.serve_forever, name="https-443", daemon=True))

    for t in threads:
        t.start()

    logger.info("sandbox-mock-services ready (HTTP :8090/:80, HTTPS :443, HTTP :9105, UDP DNS :5353)")

    def _handle_sig(_sig: int, _frame: Any) -> None:
        stop_event.set()
        for srv in http_servers:
            threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    while not stop_event.is_set():
        stop_event.wait(0.5)

    for srv in http_servers:
        srv.server_close()


if __name__ == "__main__":
    main()
