"""Tests for Node.js render_bridge.js + generator.js rendering across all targets and devices."""
from __future__ import annotations

import json
import yaml

from app.compiler import compile_policy
from app.config import BACKEND_ROOT
from app.renderer import Renderer
from tests.conftest import (
    SYNTHETIC_CLIENT_OVERLAY,
    SYNTHETIC_HOME_WG,
    SYNTHETIC_NODES,
    SYNTHETIC_SINGBOX_OVERLAY,
)


def test_render_all_targets_and_devices(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    assert compiled.ok

    proxies = [n["outbound"] for n in SYNTHETIC_NODES]
    renderer = Renderer(BACKEND_ROOT / "engine")
    rendered = renderer.render_all(
        rules_json=compiled.rules_json,
        proxies=proxies,
        singbox_overlay=SYNTHETIC_SINGBOX_OVERLAY,
        client_overlay=SYNTHETIC_CLIENT_OVERLAY,
        home_wg=SYNTHETIC_HOME_WG,
        devices=synthetic_policy["devices"],
    )

    # 1. sing-box JSON
    singbox_cfg = json.loads(rendered["singbox"])
    assert "outbounds" in singbox_cfg and "route" in singbox_cfg and "dns" in singbox_cfg
    us_group = next(o for o in singbox_cfg["outbounds"] if o.get("tag") == "🇺🇲 美国")
    # Premium preferred over RackNerd
    assert us_group["outbounds"][0] == "🇺🇸US-Premium-1"
    assert us_group["default"] == "🇺🇸US-Premium-1"

    # 2. Clash YAML (base)
    cl = yaml.safe_load(rendered["clash"])
    assert len(cl["proxies"]) == len(proxies)
    assert not any(p["name"] == "🏠 WG" for p in cl["proxies"])
    assert cl["dns"] == {
        "enable": True,
        "ipv6": False,
        "enhanced-mode": "fake-ip",
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "proxy-server-nameserver": ["223.5.5.5", "https://dns.alidns.com/dns-query"],
        "nameserver": ["223.5.5.5", "https://dns.alidns.com/dns-query"],
        "fallback": ["https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"],
    }

    # 3. Clash device=mbp & device=phone inject 🏠 WG and keep hardened DNS
    cl_mbp = yaml.safe_load(rendered["device:mbp:clash"])
    wg_proxy = next(p for p in cl_mbp["proxies"] if p["name"] == "🏠 WG")
    assert wg_proxy["type"] == "wireguard"
    assert wg_proxy["ip"] == "10.99.0.2"
    assert wg_proxy["server"] == "wg-home.example.test"
    home_group = next(g for g in cl_mbp["proxy-groups"] if g["name"] == "🏠 Home")
    assert "🏠 WG" in home_group["proxies"]
    assert cl_mbp["dns"] == cl["dns"]
    cl_mate = yaml.safe_load(rendered["device:phone:clash"])
    assert cl_mate["dns"] == cl["dns"]

    # 4. Surge base: no missing surge sources, VLESS nodes excluded
    sg_base = rendered["surge"]
    assert "# [no surge source]" not in sg_base
    assert "JP-Node-2" not in sg_base
    assert "US-Premium-1 = trojan" in sg_base
    assert "[WireGuard HomeWG]" not in sg_base

    # 5. Surge device=iphone & device=mbp inject [WireGuard HomeWG] with respective self-ip
    sg_iphone = rendered["device:iphone:surge"]
    assert "# [no surge source]" not in sg_iphone
    assert "[WireGuard HomeWG]" in sg_iphone
    assert "self-ip = 10.99.0.3" in sg_iphone
    assert "🏠 WG = wireguard, section-name=HomeWG" in sg_iphone

    sg_mbp = rendered["device:mbp:surge"]
    assert "[WireGuard HomeWG]" in sg_mbp
    assert "self-ip = 10.99.0.2" in sg_mbp


def test_validate_singbox_runs_both_local_and_router_when_enabled(tmp_path, monkeypatch):
    import subprocess
    from app.config import Settings
    from app.validator import _validate_singbox

    fake_sb = tmp_path / "sing-box"
    fake_sb.write_text("#!/bin/sh\nexit 0\n")
    settings = Settings(
        data_dir=tmp_path / "data",
        secrets_dir=tmp_path / "secrets",
        frontend_dist_dir=tmp_path / "dist",
        engine_dir=BACKEND_ROOT / "engine",
        router_ssh="root@192.168.1.2",
        mihomo_bin="mihomo",
        singbox_bin=str(fake_sb),
        node_bin="node",
        legacy_sub_prefix="",
        admin_auth_token="",
        sub_base_url="",
        auto_warmup_rulesets=False,
        ruleset_auto_refresh=False,
    )

    calls: list[list[str]] = []

    def fake_run(cmd, *args, **kwargs):
        calls.append(list(cmd))
        if cmd[0] == str(fake_sb) and cmd[1] == "version":
            return subprocess.CompletedProcess(cmd, 0, stdout="sing-box version 1.12.25\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    status, detail = _validate_singbox(json.dumps({"outbounds": [], "route": {}}), settings, check_router=True)
    assert status == "ok"
    assert "sing-box version 1.12.25" in detail
    assert "root@192.168.1.2" in detail
    assert any(c[0] == str(fake_sb) and c[1] == "check" for c in calls)
    assert any(c[0] == "ssh" and "root@192.168.1.2" in c for c in calls)
