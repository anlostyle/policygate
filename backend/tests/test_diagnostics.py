"""Tests for One-Click Chain Diagnostics (`POST /api/diagnostics/run`)."""
from __future__ import annotations

from typing import Any

import httpx

from app.diagnostics import is_fakeip


def test_is_fakeip_helper():
    assert is_fakeip("198.18.0.1") is True
    assert is_fakeip("198.19.255.254") is True
    assert is_fakeip("28.0.0.1") is True
    assert is_fakeip("28.123.45.67") is True
    assert is_fakeip("198.20.0.1") is False
    assert is_fakeip("93.184.216.34") is False
    assert is_fakeip("223.5.5.5") is False
    assert is_fakeip("not-an-ip") is False


def test_diagnostics_all_five_checks_healthy_and_readonly(test_env, monkeypatch):
    client = test_env["client"]
    app = test_env["app"]
    secrets_dir = test_env["secrets_dir"]

    # Enable AGH + conn_agents in test settings
    (secrets_dir / "agh.env").write_text(
        "AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=diag-secret\n",
        encoding="utf-8",
    )
    object.__setattr__(
        app.state.settings,
        "conn_agents",
        (("192.0.2.50", "http://192.0.2.50:9105"), ("192.0.2.10", "http://192.0.2.10:9105")),
    )

    methods_seen: list[str] = []

    async def fake_agh_status(device_registry=None, timeout=None):
        return {
            "configured": True,
            "reachable": True,
            "version": "v0.107.75",
            "running": True,
            "protection_enabled": True,
            "filtering_enabled": True,
            "cache_enabled": True,
            "cache_optimistic": True,
            "upstream_dns": ["192.0.2.2:5353"],
            "fallback_dns": ["223.5.5.5"],
        }

    async def fake_resolve_ipv4(domain: str, *, dns_server: str = "", timeout: float = 3.0):
        if "baidu" in domain:
            return ["110.242.68.3"]
        return ["142.250.190.4"]

    class MockDiagHTTPClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url: str, headers=None):
            methods_seen.append(f"GET {url}")
            if url.endswith("/version"):
                return httpx.Response(200, json={"version": "sing-box 1.12.25"})
            if url.endswith("/proxies"):
                return httpx.Response(
                    200,
                    json={
                        "proxies": {
                            "🚀 默认代理": {"type": "Selector", "now": "🇺🇲 美国", "all": ["🇺🇲 美国"]},
                            "🇺🇲 美国": {"type": "Selector", "now": "🇺🇸US-Premium-1", "all": ["🇺🇸US-Premium-1"]},
                            "🇺🇸US-Premium-1": {"type": "Trojan", "history": [{"delay": 150}]},
                        }
                    },
                )
            if "/delay?" in url:
                return httpx.Response(200, json={"delay": 142})
            if url.endswith("/health"):
                return httpx.Response(
                    200,
                    json={"host_label": "host-a", "containers_count": 5, "ctnetlink_ok": True},
                )
            return httpx.Response(404)

    monkeypatch.setattr(app.state.agh_client, "get_status", fake_agh_status)
    monkeypatch.setattr("app.diagnostics.resolve_domain_ipv4", fake_resolve_ipv4)
    monkeypatch.setattr("app.diagnostics.httpx.AsyncClient", MockDiagHTTPClient)
    monkeypatch.setattr(
        app.state.gateway_driver,
        "probe_pbr_return",
        lambda: {
            "status": "ok",
            "summary": "已检测到 nftables pbr_return 表及 1 条策略路由规则",
            "details": {"pbr_return_table_present": True},
        },
    )

    resp = client.post("/api/diagnostics/run")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["driver"] == "legacy_ssh"
    assert isinstance(body["total_latency_ms"], int)
    assert body["checked_at"]

    checks = body["checks"]
    assert [c["id"] for c in checks] == ["agh", "dns_realip", "gateway_proxy", "pbr_return", "conn_agents"]
    assert all(c["status"] == "ok" for c in checks)

    gw_check = next(c for c in checks if c["id"] == "gateway_proxy")
    assert gw_check["details"]["core"] == "sing-box"
    assert gw_check["details"]["probes"][0]["delay_ms"] == 142
    # Confirm purely read-only GET probes (never mutating proxy selections)
    assert all(m.startswith("GET ") for m in methods_seen)


def test_diagnostics_detects_fakeip_and_partial_failures(test_env, monkeypatch):
    client = test_env["client"]
    app = test_env["app"]
    secrets_dir = test_env["secrets_dir"]

    (secrets_dir / "agh.env").write_text(
        "AGH_URL=http://192.0.2.3:3000\nAGH_USERNAME=admin\nAGH_PASSWORD=pw\n",
        encoding="utf-8",
    )
    object.__setattr__(
        app.state.settings,
        "conn_agents",
        (("192.0.2.50", "http://192.0.2.50:9105"), ("192.0.2.10", "http://192.0.2.10:9105")),
    )

    async def fake_agh_down(device_registry=None, timeout=None):
        return {"configured": True, "reachable": False, "error": "connection refused"}

    async def fake_resolve_fakeip(domain: str, *, dns_server: str = "", timeout: float = 3.0):
        if "google" in domain:
            return ["198.18.0.42"]  # FakeIP!
        return ["110.242.68.3"]

    class PartialHTTPClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url: str, headers=None):
            if url.endswith("/version"):
                return httpx.Response(200, json={"version": "mihomo 1.19.0", "meta": True})
            if url.endswith("/proxies"):
                return httpx.Response(
                    200,
                    json={
                        "proxies": {
                            "🚀 默认代理": {"type": "Selector", "now": "🇺🇸US-Premium-1", "all": ["🇺🇸US-Premium-1"]},
                            "📺 流媒体": {"type": "Selector", "now": "🇯🇵JP-Premium-1", "all": ["🇯🇵JP-Premium-1"]},
                            "🇺🇸US-Premium-1": {"type": "Trojan"},
                            "🇯🇵JP-Premium-1": {"type": "Trojan"},
                        }
                    },
                )
            if "/delay?" in url:
                if "JP-Premium" in url:
                    return httpx.Response(504, json={"message": "timeout"})
                return httpx.Response(200, json={"delay": 160})
            if "192.0.2.50:9105/health" in url:
                return httpx.Response(200, json={"host_label": "docker-host-1", "containers_count": 3, "ctnetlink_ok": True})
            if "192.0.2.10:9105/health" in url:
                raise httpx.ConnectTimeout("timed out")
            return httpx.Response(404)

    monkeypatch.setattr(app.state.agh_client, "get_status", fake_agh_down)
    monkeypatch.setattr("app.diagnostics.resolve_domain_ipv4", fake_resolve_fakeip)
    monkeypatch.setattr("app.diagnostics.httpx.AsyncClient", PartialHTTPClient)
    monkeypatch.setattr(
        app.state.gateway_driver,
        "probe_pbr_return",
        lambda: {"status": "warn", "summary": "未发现 pbr_return 表", "details": {}},
    )

    resp = client.post("/api/diagnostics/run")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "error"
    by_id: dict[str, Any] = {c["id"]: c for c in body["checks"]}

    assert by_id["agh"]["status"] == "error"
    assert by_id["dns_realip"]["status"] == "error"
    assert "198.18.0.42" in by_id["dns_realip"]["summary"]
    assert by_id["gateway_proxy"]["status"] == "warn"
    assert by_id["gateway_proxy"]["details"]["core"] == "Mihomo"
    assert by_id["pbr_return"]["status"] == "warn"
    assert by_id["conn_agents"]["status"] == "warn"
    assert by_id["conn_agents"]["details"]["online"] == 1


def test_diagnostics_unconfigured_components_gracefully_skip(test_env, monkeypatch):
    monkeypatch.delenv("AGH_URL", raising=False)
    client = test_env["client"]

    async def fake_resolve_real(domain: str, *, dns_server: str = "", timeout: float = 3.0):
        return ["93.184.216.34"]

    class MinimalGWClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url: str, headers=None):
            if url.endswith("/version"):
                return httpx.Response(200, json={"version": "sing-box 1.12.25"})
            if url.endswith("/proxies"):
                return httpx.Response(
                    200,
                    json={
                        "proxies": {
                            "🚀 默认代理": {"type": "Selector", "now": "🇺🇸US-Premium-1", "all": ["🇺🇸US-Premium-1"]},
                            "🇺🇸US-Premium-1": {"type": "Trojan"},
                        }
                    },
                )
            if "/delay?" in url:
                return httpx.Response(200, json={"delay": 120})
            return httpx.Response(404)

    monkeypatch.setattr("app.diagnostics.resolve_domain_ipv4", fake_resolve_real)
    monkeypatch.setattr("app.diagnostics.httpx.AsyncClient", MinimalGWClient)

    resp = client.post("/api/diagnostics/run")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    by_id = {c["id"]: c for c in body["checks"]}
    assert by_id["agh"]["status"] == "skipped"
    assert by_id["dns_realip"]["status"] == "ok"
    assert by_id["gateway_proxy"]["status"] == "ok"
    assert by_id["pbr_return"]["status"] == "skipped"
    assert by_id["conn_agents"]["status"] == "skipped"
