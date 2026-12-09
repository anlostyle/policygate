"""Unit and API tests for BandwagonHost (KiwiVM) & SolusVM VPS traffic quota monitoring."""
from __future__ import annotations

import json
import os
import stat
from typing import Any

import pytest

from app.vps_monitor import (
    VPSMonitorError,
    parse_kiwivm_response,
    parse_solusvm_response,
)


def test_parse_kiwivm_with_multiplier_and_suspended():
    now_ts = 1_700_000_000.0
    next_reset = int(now_ts + 5.2 * 86400)  # ~5.2 days -> ceil = 6 days
    plan_bytes = 1000 * 1024 * 1024 * 1024  # 1000 GiB
    raw_counter = 200 * 1024 * 1024 * 1024  # 200 GiB raw

    sample = {
        "error": 0,
        "plan": "kvmv5-10g-512m-cn2gia-e",
        "node_datacenter": "USCA_6",
        "node_location": "US, California",
        "hostname": "bwh-us.example.test",
        "plan_monthly_data": plan_bytes,
        "data_counter": raw_counter,
        "monthly_data_multiplier": 3,
        "data_next_reset": next_reset,
        "suspended": True,
    }
    res = parse_kiwivm_response(sample, now_ts=now_ts)
    assert res["provider"] == "kiwivm"
    assert res["multiplier"] == 3.0
    assert res["raw_used_bytes"] == raw_counter
    assert res["used_bytes"] == raw_counter * 3
    assert res["remaining_bytes"] == plan_bytes - raw_counter * 3
    assert res["used_pct"] == 60.0
    assert res["days_until_reset"] == 6
    assert res["next_reset_ts"] == next_reset
    assert res["next_reset_iso"] is not None
    assert res["datacenter"] == "USCA_6"
    assert res["location"] == "US, California"
    assert res["plan"] == "kvmv5-10g-512m-cn2gia-e"
    assert res["suspended"] is True


def test_parse_kiwivm_error_code_raises():
    with pytest.raises(VPSMonitorError, match="788888"):
        parse_kiwivm_response({"error": 788888, "message": "Authentication failure"})


def test_parse_solusvm_success_and_error():
    total = 2_000_000_000_000
    used = 500_000_000_000
    free = 1_500_000_000_000
    xml_ok = f"<status>success</status><statusmsg></statusmsg><hostname>rn-us.test</hostname><bw>{total},{used},{free},25</bw>"
    res = parse_solusvm_response(xml_ok, now_ts=1_700_000_000.0)
    assert res["provider"] == "solusvm"
    assert res["plan_bytes"] == total
    assert res["used_bytes"] == used
    assert res["remaining_bytes"] == free
    assert res["used_pct"] == 25.0
    assert res["multiplier"] == 1.0
    assert res["suspended"] is False

    with pytest.raises(VPSMonitorError, match="Invalid key"):
        parse_solusvm_response("<status>error</status><statusmsg>Invalid key</statusmsg>")


def test_parse_solusvm_root_wrapped_racknerd_xml_and_html_rejection():
    total = 3_221_225_472_000
    used = 429_496_729_600
    free = 2_791_728_742_400
    wrapped_ok = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<ctrl><status>success</status><statusmsg></statusmsg><hostname>racknerd-us.test</hostname>"
        f"<bw>{total},{used},{free},13</bw></ctrl>"
    )
    res = parse_solusvm_response(wrapped_ok, now_ts=1_700_000_000.0)
    assert res["provider"] == "solusvm"
    assert res["plan_bytes"] == total
    assert res["used_bytes"] == used
    assert res["remaining_bytes"] == free
    assert res["used_pct"] == 13.0
    assert res["hostname"] == "racknerd-us.test"

    wrapped_err = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<ctrl><status>error</status><statusmsg>Invalid key or hash</statusmsg></ctrl>"
    )
    with pytest.raises(VPSMonitorError, match="SolusVM API 错误: Invalid key or hash"):
        parse_solusvm_response(wrapped_err)

    html_resp = "<!DOCTYPE html><html><head><title>404</title></head><body>Not Found</body></html>"
    with pytest.raises(VPSMonitorError, match="非 SolusVM XML 响应"):
        parse_solusvm_response(html_resp)


def test_vps_monitor_crud_0600_masking_and_secret_preservation(test_env, monkeypatch):
    client = test_env["client"]
    secrets_dir = test_env["secrets_dir"]
    raw_secret = "private_SUPER_SECRET_KIWIVM_KEY_9876"

    async def fake_fetch(monitor: dict[str, Any], *, timeout: float = 12.0) -> dict[str, Any]:
        assert monitor["api_key"] == raw_secret
        return parse_kiwivm_response(
            {
                "error": 0,
                "plan": "cn2-gia",
                "node_datacenter": "USCA_6",
                "node_location": "Los Angeles",
                "plan_monthly_data": 500 * 1024**3,
                "data_counter": 205 * 1024**3,
                "monthly_data_multiplier": 2,
                "data_next_reset": 1_900_000_000,
                "suspended": False,
            },
            now_ts=1_899_000_000.0,
        )

    monkeypatch.setattr("app.vps_monitor.fetch_monitor_usage", fake_fetch)

    # 1. Create monitor (triggers immediate first fetch)
    r_create = client.post(
        "/api/vps/monitors",
        json={
            "name": "CloudVPS US Premium",
            "node_name": "🇺🇸US-Premium-1",
            "provider": "kiwivm",
            "veid": "1234567",
            "api_key": raw_secret,
            "warn_threshold_pct": 80,
            "enabled": True,
        },
    )
    assert r_create.status_code == 200
    body = r_create.json()
    assert raw_secret not in json.dumps(body)
    mon = body["monitor"]
    mid = mon["id"]
    assert mon["has_api_key"] is True
    assert mon["api_key_masked"] == "****9876"
    assert "api_key" not in mon
    assert mon["usage"]["used_pct"] == 82.0
    assert mon["status"] == "warn"  # >= 80% warn threshold

    # 2. Verify SECRETS_DIR/vps_monitors.json exists with 0600 permissions
    sec_file = secrets_dir / "vps_monitors.json"
    assert sec_file.is_file()
    mode = stat.S_IMODE(os.stat(sec_file).st_mode)
    assert mode == 0o600

    # 3. Verify GET /api/vps/monitors never leaks raw secret
    r_list = client.get("/api/vps/monitors")
    assert r_list.status_code == 200
    assert raw_secret not in r_list.text
    listed = r_list.json()["monitors"]
    assert len(listed) == 1
    assert listed[0]["api_key_masked"] == "****9876"

    # 4. Partial update with blank api_key must preserve existing secret
    r_upd = client.put(
        f"/api/vps/monitors/{mid}",
        json={
            "name": "CloudVPS US Premium (Renamed)",
            "api_key": "",
            "warn_threshold_pct": 85,
        },
    )
    assert r_upd.status_code == 200
    assert raw_secret not in r_upd.text
    updated = r_upd.json()["monitor"]
    assert updated["name"] == "CloudVPS US Premium (Renamed)"
    assert updated["api_key_masked"] == "****9876"
    assert updated["status"] == "ok"  # 82% < 85%

    # Verify stored raw secret is still intact
    stored = json.loads(sec_file.read_text(encoding="utf-8"))
    assert stored["monitors"][0]["api_key"] == raw_secret

    # 5. Test endpoint with saved monitor id & blank api_key succeeds without leaking secret
    r_test = client.post(
        "/api/vps/test",
        json={"id": mid, "provider": "kiwivm", "veid": "1234567", "api_key": ""},
    )
    assert r_test.status_code == 200
    assert raw_secret not in r_test.text
    assert r_test.json()["ok"] is True
    assert r_test.json()["usage"]["used_pct"] == 82.0

    # 6. Refresh keeps cached usage snapshot when upstream fails transiently
    async def fake_fetch_fail(monitor: dict[str, Any], *, timeout: float = 12.0) -> dict[str, Any]:
        raise VPSMonitorError(f"timeout reaching upstream with {raw_secret}")

    monkeypatch.setattr("app.vps_monitor.fetch_monitor_usage", fake_fetch_fail)
    r_ref = client.post("/api/vps/refresh", json={"monitor_id": mid})
    assert r_ref.status_code == 200
    assert raw_secret not in r_ref.text
    refreshed = r_ref.json()["monitors"][0]
    assert refreshed["usage"]["used_pct"] == 82.0  # cached usage preserved!
    assert refreshed["last_error"] is not None

    # 7. Delete removes monitor cleanly
    r_del = client.delete(f"/api/vps/monitors/{mid}")
    assert r_del.status_code == 200
    assert r_del.json()["monitors"] == []
