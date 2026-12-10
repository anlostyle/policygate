"""Comprehensive tests for multi-protocol URI/Clash parsing and 3-target rendering (sing-box / Mihomo / Surge)."""
from __future__ import annotations

import base64
import json
import yaml
import pytest

from app.compiler import compile_policy, match_nodes_for_region
from app.config import BACKEND_ROOT
from app.node_parser import (
    UnsupportedProxyError,
    clash_proxy_to_singbox,
    client_compat,
    parse_uri,
    serialize_uri,
)
from app.renderer import Renderer


def test_parse_and_roundtrip_hysteria2_tuic_anytls_and_ss_plugins():
    # 1. hysteria2:// and hy2://
    hy2_uri = (
        "hy2://hy2-secret-pass@hy2.example.test:443"
        "?sni=cdn.example.test&insecure=1&obfs=salamander&obfs-password=obfs-key-9"
        "&alpn=h3&mport=20000-20010,30000&up=100&down=500#🇭🇰HK-Hy2-Obfs"
    )
    ob_hy2 = parse_uri(hy2_uri)
    assert ob_hy2["type"] == "hysteria2"
    assert ob_hy2["tag"] == "🇭🇰HK-Hy2-Obfs"
    assert ob_hy2["password"] == "hy2-secret-pass"
    assert ob_hy2["tls"] == {"enabled": True, "server_name": "cdn.example.test", "insecure": True, "alpn": ["h3"]}
    assert ob_hy2["obfs"] == {"type": "salamander", "password": "obfs-key-9"}
    assert ob_hy2["server_ports"] == ["20000:20010", "30000:30000"]
    assert ob_hy2["up_mbps"] == 100
    assert ob_hy2["down_mbps"] == 500
    assert client_compat(ob_hy2) == {"singbox": True, "clash": True, "surge": False}

    # Plain hysteria2 (no obfs) -> Surge 5 compatible!
    hy2_plain = parse_uri("hysteria2://plainpass@hy2-plain.example.test:443?sni=hy2.example.test#🇭🇰HK-Hy2-Plain")
    assert client_compat(hy2_plain) == {"singbox": True, "clash": True, "surge": True}
    assert parse_uri(serialize_uri(hy2_plain)) == hy2_plain

    # hysteria2 with pinSHA256 sets tls.insecure without emitting invalid sing-box field
    hy2_pin = parse_uri("hysteria2://p@host.example.test:443?pinSHA256=abcdef123456#HK-Pin")
    assert hy2_pin["tls"]["insecure"] is True
    assert "pinSHA256" not in hy2_pin["tls"]

    # 2. tuic://
    tuic_uri = (
        "tuic://11111111-2222-3333-4444-555555555555:tuicPass@tuic.example.test:8443"
        "?sni=tuic.example.test&alpn=h3&congestion_control=bbr&udp_relay_mode=native&allow_insecure=1&disable_sni=1#🇯🇵JP-TUIC"
    )
    ob_tuic = parse_uri(tuic_uri)
    assert ob_tuic["type"] == "tuic"
    assert ob_tuic["uuid"] == "11111111-2222-3333-4444-555555555555"
    assert ob_tuic["password"] == "tuicPass"
    assert ob_tuic["congestion_control"] == "bbr"
    assert ob_tuic["udp_relay_mode"] == "native"
    assert ob_tuic["tls"]["insecure"] is True
    assert ob_tuic["tls"]["disable_sni"] is True
    assert client_compat(ob_tuic) == {"singbox": True, "clash": True, "surge": False}
    assert parse_uri(serialize_uri(ob_tuic)) == ob_tuic

    # 3. anytls:// (supported by Surge iOS 5.17+ / Mac 6.4.3+)
    anytls_uri = (
        "anytls://anyPass99@anytls.example.test:443"
        "?sni=anytls.example.test&insecure=1&alpn=h2&fp=chrome#🇸🇬SG-AnyTLS"
    )
    ob_anytls = parse_uri(anytls_uri)
    assert ob_anytls["type"] == "anytls"
    assert ob_anytls["password"] == "anyPass99"
    assert ob_anytls["tls"]["utls"] == {"enabled": True, "fingerprint": "chrome"}
    assert client_compat(ob_anytls) == {"singbox": True, "clash": True, "surge": True}
    assert parse_uri(serialize_uri(ob_anytls)) == ob_anytls

    # 4. ss:// with simple-obfs plugin -> normalized to obfs-local & Surge compatible
    ss_userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:ss-secret").decode().rstrip("=")
    ss_obfs_uri = f"ss://{ss_userinfo}@ss.example.test:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.test#🇭🇰HK-SS-Obfs"
    ob_ss_obfs = parse_uri(ss_obfs_uri)
    assert ob_ss_obfs["plugin"] == "obfs-local"
    assert ob_ss_obfs["plugin_opts"] == "obfs=http;obfs-host=cdn.example.test"
    assert client_compat(ob_ss_obfs) == {"singbox": True, "clash": True, "surge": True}

    # 5. ss:// with v2ray-plugin -> NOT Surge compatible
    ss_v2_uri = f"ss://{ss_userinfo}@ss2.example.test:443/?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Btls%3Bhost%3Dws.example.test#🇭🇰HK-SS-V2"
    ob_ss_v2 = parse_uri(ss_v2_uri)
    assert ob_ss_v2["plugin"] == "v2ray-plugin"
    assert client_compat(ob_ss_v2) == {"singbox": True, "clash": True, "surge": False}

    # 6. ss:// SS2022 AES-GCM ciphers -> preserves colon in password & Surge compatible;
    #    chacha20-poly1305 SS2022 remains Surge-incompatible
    ss2022_uri = "ss://2022-blake3-aes-128-gcm:serverKeyBase64%3AuserKeyBase64@ss2022.example.test:8388#🇯🇵JP-SS2022"
    ob_ss2022 = parse_uri(ss2022_uri)
    assert ob_ss2022["method"] == "2022-blake3-aes-128-gcm"
    assert ob_ss2022["password"] == "serverKeyBase64:userKeyBase64"
    assert client_compat(ob_ss2022) == {"singbox": True, "clash": True, "surge": True}

    ss2022_chacha_uri = "ss://2022-blake3-chacha20-poly1305:serverKeyBase64@ss2022c.example.test:8388#🇯🇵JP-SS2022-ChaCha"
    ob_ss2022_chacha = parse_uri(ss2022_chacha_uri)
    assert client_compat(ob_ss2022_chacha) == {"singbox": True, "clash": True, "surge": False}


def test_clash_proxy_to_singbox_all_protocols_and_unsupported():
    proxies = [
        {
            "name": "🇭🇰HK-SS",
            "type": "ss",
            "server": "hk-ss.example.test",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "p1",
            "plugin": "obfs",
            "plugin-opts": {"mode": "tls", "host": "cdn.example.test"},
        },
        {
            "name": "🇯🇵JP-VMess-WS",
            "type": "vmess",
            "server": "jp-vm.example.test",
            "port": 443,
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "alterId": 0,
            "cipher": "auto",
            "tls": True,
            "servername": "jp-vm.example.test",
            "skip-cert-verify": True,
            "network": "ws",
            "ws-opts": {"path": "/v2", "headers": {"Host": "jp-vm.example.test"}},
        },
        {
            "name": "🇺🇲US-VLESS-Reality",
            "type": "vless",
            "server": "us-vl.example.test",
            "port": 443,
            "uuid": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
            "flow": "xtls-rprx-vision",
            "tls": True,
            "servername": "www.microsoft.com",
            "client-fingerprint": "chrome",
            "reality-opts": {"public-key": "PUBKEY_SYNTH", "short-id": "a1b2"},
        },
        {
            "name": "🇸🇬SG-Trojan",
            "type": "trojan",
            "server": "sg-tr.example.test",
            "port": 443,
            "password": "tr-pw",
            "sni": "sg-tr.example.test",
            "client-fingerprint": "firefox",
            "skip-cert-verify": False,
        },
        {
            "name": "🇭🇰HK-Hy2",
            "type": "hysteria2",
            "server": "hk-hy2.example.test",
            "port": 443,
            "password": "hy2-pw",
            "sni": "hk-hy2.example.test",
            "ports": "10000-10020",
            "up": "50 Mbps",
            "down": "200 Mbps",
        },
        {
            "name": "🇯🇵JP-TUIC",
            "type": "tuic",
            "server": "jp-tuic.example.test",
            "port": 8443,
            "uuid": "cccccccc-dddd-eeee-ffff-000000000000",
            "password": "tuic-pw",
            "sni": "jp-tuic.example.test",
            "alpn": ["h3"],
            "congestion-controller": "bbr",
            "udp-relay-mode": "native",
        },
        {
            "name": "🇸🇬SG-AnyTLS",
            "type": "anytls",
            "server": "sg-any.example.test",
            "port": 443,
            "password": "any-pw",
            "sni": "sg-any.example.test",
            "client-fingerprint": "chrome",
            "idle-session-check-interval": 30,
            "idle-session-timeout": 60,
            "min-idle-session": 2,
            "dialer-proxy": "🇭🇰 香港",
        },
    ]

    converted = [clash_proxy_to_singbox(p) for p in proxies]
    assert [c["type"] for c in converted] == [
        "shadowsocks",
        "vmess",
        "vless",
        "trojan",
        "hysteria2",
        "tuic",
        "anytls",
    ]
    assert converted[0]["plugin"] == "obfs-local"
    assert converted[0]["plugin_opts"] == "obfs=tls;obfs-host=cdn.example.test"
    assert converted[2]["tls"]["reality"]["public_key"] == "PUBKEY_SYNTH"
    assert converted[3]["tls"]["utls"]["fingerprint"] == "firefox"
    assert converted[4]["server_ports"] == ["10000:10020"]
    assert converted[4]["down_mbps"] == 200
    assert converted[6]["idle_session_check_interval"] == "30s"
    assert converted[6]["min_idle_session"] == 2
    assert converted[6]["detour"] == "🇭🇰 香港"

    with pytest.raises(UnsupportedProxyError):
        clash_proxy_to_singbox({"name": "Old-SSR", "type": "ssr", "server": "x.test", "port": 443})
    with pytest.raises(UnsupportedProxyError):
        clash_proxy_to_singbox({"name": "Snell-Node", "type": "snell", "server": "x.test", "port": 443})


def test_three_target_rendering_multi_protocol_and_surge_allowlist(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    assert compiled.ok

    proxies = [
        # Surge-compatible
        parse_uri("trojan://pw1@hk-tr.example.test:443?sni=hk-tr.example.test&fp=chrome#🇭🇰HK-Trojan-Strict"),
        parse_uri("trojan://pw2@hk-ws.example.test:443?sni=hk-ws.example.test&allowInsecure=1&type=ws&path=%2Fws&host=ws.example.test#🇭🇰HK-Trojan-WS"),
        parse_uri("hysteria2://hy2pw@hk-hy2.example.test:443?sni=hk-hy2.example.test&down=300#🇭🇰HK-Hy2-Plain"),
        parse_uri(
            "ss://"
            + base64.urlsafe_b64encode(b"aes-256-gcm:sspw").decode().rstrip("=")
            + "@jp-ss.example.test:8388/?plugin=simple-obfs%3Bobfs%3Dhttp%3Bobfs-host%3Dcdn.example.test#🇯🇵JP-SS-Obfs"
        ),
        parse_uri(
            "vmess://"
            + base64.b64encode(
                json.dumps({
                    "v": "2",
                    "ps": "🇺🇲US-VMess-WS",
                    "add": "us-vm.example.test",
                    "port": "443",
                    "id": "11111111-2222-3333-4444-555555555555",
                    "aid": "0",
                    "scy": "auto",
                    "net": "ws",
                    "path": "/chat",
                    "host": "us-vm.example.test",
                    "tls": "tls",
                    "sni": "us-vm.example.test",
                }).encode()
            ).decode()
        ),
        parse_uri("anytls://anypw@sg-any.example.test:443?sni=sg.example.test&fp=chrome#🇸🇬SG-AnyTLS"),
        {**parse_uri("ss://2022-blake3-aes-128-gcm:k1%3Ak2@us-ss22.example.test:8388#🇺🇲US-SS2022"), "detour": "🇭🇰 香港"},
        # NOT Surge-compatible (must be excluded from Surge, never rendered as `= direct`)
        parse_uri("hysteria2://hy2obfs@hk-hy2-obfs.example.test:443?sni=hk.example.test&obfs=salamander&obfs-password=op#🇭🇰HK-Hy2-Obfs"),
        parse_uri("tuic://11111111-2222-3333-4444-555555555555:tpw@jp-tuic.example.test:8443?sni=jp.example.test&congestion_control=bbr#🇯🇵JP-TUIC"),
        parse_uri("ss://2022-blake3-chacha20-poly1305:k1@us-ss22-chacha.example.test:8388#🇺🇲US-SS2022-ChaCha"),
        parse_uri(
            "vmess://"
            + base64.b64encode(
                json.dumps({
                    "v": "2",
                    "ps": "🇯🇵JP-VMess-gRPC",
                    "add": "jp-grpc.example.test",
                    "port": "443",
                    "id": "11111111-2222-3333-4444-555555555555",
                    "net": "grpc",
                    "path": "grpc-svc",
                    "tls": "tls",
                    "sni": "jp-grpc.example.test",
                }).encode()
            ).decode()
        ),
        # Unknown type -> cleanly excluded from both Clash and Surge
        {"tag": "🇺🇲US-Unknown-Proto", "type": "custom_unknown", "server": "x.example.test", "server_port": 443},
    ]

    renderer = Renderer(BACKEND_ROOT / "engine")
    clash_yaml = renderer.render("clash", compiled.rules_json, proxies)
    surge_conf = renderer.render("surge", compiled.rules_json, proxies)

    # Verify Mihomo/Clash output
    clash_doc = yaml.safe_load(clash_yaml)
    clash_by_name = {p["name"]: p for p in clash_doc["proxies"]}
    assert "🇺🇲US-Unknown-Proto" not in clash_by_name
    assert clash_by_name["🇭🇰HK-Trojan-Strict"]["client-fingerprint"] == "chrome"
    assert clash_by_name["🇭🇰HK-Hy2-Obfs"]["type"] == "hysteria2"
    assert clash_by_name["🇭🇰HK-Hy2-Obfs"]["obfs"] == "salamander"
    assert clash_by_name["🇭🇰HK-Hy2-Obfs"]["obfs-password"] == "op"
    assert clash_by_name["🇯🇵JP-TUIC"]["type"] == "tuic"
    assert clash_by_name["🇯🇵JP-TUIC"]["congestion-controller"] == "bbr"
    assert clash_by_name["🇸🇬SG-AnyTLS"]["type"] == "anytls"
    assert clash_by_name["🇸🇬SG-AnyTLS"]["password"] == "anypw"
    assert clash_by_name["🇺🇲US-SS2022"]["dialer-proxy"] == "🇭🇰 香港"
    assert clash_by_name["🇯🇵JP-SS-Obfs"]["plugin"] == "obfs"
    assert clash_by_name["🇯🇵JP-SS-Obfs"]["plugin-opts"] == {"mode": "http", "host": "cdn.example.test"}

    # Verify Surge output
    proxy_section = surge_conf.split("[Proxy]\n", 1)[1].split("\n\n", 1)[0].splitlines()
    non_compat_direct = [l for l in proxy_section if l.endswith("= direct") and not l.startswith("COMPATIBLE =")]
    assert non_compat_direct == [], f"Unexpected '= direct' fallback lines in Surge: {non_compat_direct}"

    # Verify supported lines and options
    assert any("🇭🇰HK-Trojan-Strict = trojan," in l and "skip-cert-verify=false" in l for l in proxy_section)
    assert any("🇭🇰HK-Trojan-WS = trojan," in l and "skip-cert-verify=true" in l and "ws=true" in l and "ws-path=/ws" in l for l in proxy_section)
    assert any("🇭🇰HK-Hy2-Plain = hysteria2," in l and "password=hy2pw" in l and "download-bandwidth=300" in l for l in proxy_section)
    assert any("🇯🇵JP-SS-Obfs = ss," in l and "udp-relay=true" in l and "obfs=http" in l and "obfs-host=cdn.example.test" in l for l in proxy_section)
    assert any("🇺🇲US-VMess-WS = vmess," in l and "vmess-aead=true" in l and "ws=true" in l for l in proxy_section)
    assert any("🇸🇬SG-AnyTLS = anytls, sg-any.example.test, 443, password=anypw, sni=sg.example.test" in l for l in proxy_section)
    assert any("🇺🇲US-SS2022 = ss, us-ss22.example.test, 8388, encrypt-method=2022-blake3-aes-128-gcm, password=k1:k2, udp-relay=true, underlying-proxy=🇭🇰 香港" in l for l in proxy_section)

    # Verify unsupported nodes are completely absent from Surge
    for excluded in ("🇭🇰HK-Hy2-Obfs", "🇯🇵JP-TUIC", "🇺🇲US-SS2022-ChaCha", "🇯🇵JP-VMess-gRPC", "🇺🇲US-Unknown-Proto"):
        assert excluded not in surge_conf

    # Verify compiler.match_nodes_for_region matches Surge allowlist 1:1
    hk_region = {"name": "🇭🇰 香港", "filter": "港|HK"}
    hk_surge = [m["tag"] for m in match_nodes_for_region(hk_region, proxies, client="surge")]
    assert hk_surge == ["🇭🇰HK-Trojan-Strict", "🇭🇰HK-Trojan-WS", "🇭🇰HK-Hy2-Plain"]


def test_apply_home_wg_parameterized_no_hardcoded_ips(synthetic_policy):
    compiled = compile_policy(synthetic_policy)
    renderer = Renderer(BACKEND_ROOT / "engine")
    home_wg_minimal = {
        "endpoint": "wg.example.test",
        "port": 51820,
        "public_key": "PUBKEY_000",
        "devices": {
            "laptop": {"ip": "10.88.0.2", "private_key": "PRIVKEY_000"},
        },
    }
    surge_conf = renderer.render(
        "surge",
        compiled.rules_json,
        [],
        overlay={},
        home_wg=home_wg_minimal,
        device="laptop",
    )
    assert "192.168." not in surge_conf
    assert "test-url=" not in surge_conf
    assert "dns-server =" not in surge_conf

    home_wg_custom = {
        "endpoint": "wg.example.test",
        "port": 51820,
        "public_key": "PUBKEY_000",
        "test_url": "http://10.88.0.1",
        "dns": "10.88.0.53",
        "devices": {
            "laptop": {"ip": "10.88.0.2", "private_key": "PRIVKEY_000"},
        },
    }
    surge_custom = renderer.render(
        "surge",
        compiled.rules_json,
        [],
        overlay={},
        home_wg=home_wg_custom,
        device="laptop",
    )
    assert "test-url=http://10.88.0.1" in surge_custom
    assert "dns-server = 10.88.0.53" in surge_custom
