"""Tests for proxy URI parsing, serialization, and secret masking."""
from __future__ import annotations

import base64
import json

import pytest

from app.node_parser import mask_node_record, parse_uri, parse_uris, serialize_uri


def test_parse_trojan_uri_full():
    uri = (
        "trojan://syntheticPass123@us-cn2.example.test:443"
        "?security=tls&sni=cdn.example.test&alpn=h2%2Chttp%2F1.1&allowInsecure=1&type=ws&path=%2Fws&host=ws.example.test"
        "#%F0%9F%87%BA%F0%9F%87%B8US-Premium-1"
    )
    ob = parse_uri(uri)
    assert ob["tag"] == "🇺🇸US-Premium-1"
    assert ob["type"] == "trojan"
    assert ob["server"] == "us-cn2.example.test"
    assert ob["server_port"] == 443
    assert ob["password"] == "syntheticPass123"
    assert ob["tls"]["enabled"] is True
    assert ob["tls"]["server_name"] == "cdn.example.test"
    assert ob["tls"]["insecure"] is True
    assert ob["tls"]["alpn"] == ["h2", "http/1.1"]
    assert ob["transport"] == {"type": "ws", "path": "/ws", "headers": {"Host": "ws.example.test"}}

    # Round-trip serialize -> parse
    rebuilt = parse_uri(serialize_uri(ob))
    assert rebuilt == ob


def test_parse_vless_reality_uri():
    uri = (
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.11:443"
        "?encryption=none&flow=xtls-rprx-vision&security=reality"
        "&sni=www.microsoft.com&fp=chrome&pbk=SYNTHETIC_PBK_XYZ&sid=a1b2c3d4"
        "#%F0%9F%87%AF%F0%9F%87%B5JP-Node-2"
    )
    ob = parse_uri(uri)
    assert ob == {
        "tag": "🇯🇵JP-Node-2",
        "type": "vless",
        "server": "198.51.100.11",
        "server_port": 443,
        "uuid": "11111111-2222-3333-4444-555555555555",
        "flow": "xtls-rprx-vision",
        "tls": {
            "enabled": True,
            "server_name": "www.microsoft.com",
            "utls": {"enabled": True, "fingerprint": "chrome"},
            "reality": {
                "enabled": True,
                "public_key": "SYNTHETIC_PBK_XYZ",
                "short_id": "a1b2c3d4",
            },
        },
    }
    assert parse_uri(serialize_uri(ob)) == ob


def test_parse_ss_and_vmess_and_base64_batch():
    userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:ss-pass-99").decode().rstrip("=")
    ss_uri = f"ss://{userinfo}@ss.example.test:8388#SS-HK"

    vmess_json = json.dumps({
        "v": "2",
        "ps": "VMess-JP",
        "add": "vmess.example.test",
        "port": "443",
        "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "aid": "0",
        "scy": "auto",
        "net": "grpc",
        "path": "grpc-svc",
        "tls": "tls",
        "sni": "vmess.example.test",
    })
    vmess_uri = "vmess://" + base64.b64encode(vmess_json.encode()).decode()

    blob = base64.b64encode(f"{ss_uri}\n{vmess_uri}\n".encode()).decode()
    parsed = parse_uris(blob)
    assert len(parsed) == 2
    assert parsed[0]["type"] == "shadowsocks"
    assert parsed[0]["method"] == "aes-256-gcm"
    assert parsed[0]["password"] == "ss-pass-99"
    assert parsed[1]["type"] == "vmess"
    assert parsed[1]["transport"] == {"type": "grpc", "service_name": "grpc-svc"}


def test_mask_node_never_exposes_secrets():
    rec = {
        "id": "n1",
        "enabled": True,
        "note": "test",
        "outbound": parse_uri(
            "vless://secret-uuid-999@198.51.100.11:443?security=reality&sni=example.com&pbk=FULL_PUBLIC_KEY_SECRET&sid=1234#JP-1"
        ),
    }
    masked = mask_node_record(rec, matched_regions=["🇯🇵 日本"])
    dumped = json.dumps(masked)
    assert "secret-uuid-999" not in dumped
    assert "FULL_PUBLIC_KEY_SECRET" not in dumped
    assert masked["has_secret"] is True
    assert masked["client_compat"] == {"singbox": True, "clash": True, "surge": False}
    assert masked["matched_regions"] == ["🇯🇵 日本"]


def test_invalid_uri_raises():
    with pytest.raises(ValueError):
        parse_uri("http://example.com")
