"""Unit and API tests for traffic collector, SQLite WAL retention, generic filtering, leaks audit, quota forecast, and device registry."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from app.ruleset_index import DOMAIN_ROOT
from app.traffic_stats import (
    RETENTION_5M_SEC,
    RETENTION_HOURLY_SEC,
    extract_domain_root,
    extract_scene_and_outbound,
)
from tests.test_ruleset_index import _build_synthetic_geosite_dat


def test_domain_root_and_chain_helpers():
    assert extract_domain_root("rr3---sn-abc.googlevideo.com") == ("googlevideo.com", "rr3---sn-abc.googlevideo.com")
    assert extract_domain_root("www.amazon.co.jp") == ("amazon.co.jp", "www.amazon.co.jp")
    assert extract_domain_root("api.sub.example.com.cn") == ("example.com.cn", "api.sub.example.com.cn")
    assert extract_domain_root("1.1.1.1") == ("1.1.1.1", "1.1.1.1")
    assert extract_domain_root("", "8.8.8.8") == ("8.8.8.8", "8.8.8.8")

    assert extract_scene_and_outbound(["🇺🇸US-Premium-1", "🐸 手动选择", "🚀 默认代理", "🐠 漏网之鱼"]) == (
        "🐠 漏网之鱼",
        "🇺🇸US-Premium-1",
        1,
    )
    assert extract_scene_and_outbound(["DIRECT"]) == ("DIRECT", "DIRECT", 0)
    assert extract_scene_and_outbound(["🎯 全球直连", "🍏 Apple"]) == ("🍏 Apple", "🎯 全球直连", 0)
    assert extract_scene_and_outbound(["REJECT"]) == ("REJECT", "REJECT", 0)


def test_delta_accounting_long_lived_closed_and_retention(test_env):
    app = test_env["app"]
    collector = app.state.traffic_collector

    base_ts = float(int(time.time() // 3600) * 3600 + 600)
    collector._started_ts = base_ts

    # Frame 1: one brand-new connection + one pre-started connection (already had 10MB before collector start)
    old_start_iso = datetime.fromtimestamp(base_ts - 3600, tz=timezone.utc).isoformat()
    new_start_iso = datetime.fromtimestamp(base_ts + 1, tz=timezone.utc).isoformat()

    snap1 = {
        "connections": [
            {
                "id": "conn-new",
                "upload": 1000,
                "download": 5000,
                "start": new_start_iso,
                "chains": ["🇺🇸US-Premium-1", "🇺🇲 美国", "📺 流媒体"],
                "rule": "rule_set=geosite-youtube => route(📺 流媒体)",
                "metadata": {"network": "tcp", "sourceIP": "192.168.1.88", "sourcePort": "50001", "host": "r1.googlevideo.com", "destinationIP": "142.250.1.1", "destinationPort": "443"},
            },
            {
                "id": "conn-prestarted",
                "upload": 100_000,
                "download": 10_000_000,
                "start": old_start_iso,
                "chains": ["DIRECT"],
                "rule": "rule_set=geosite-cn => route(DIRECT)",
                "metadata": {"network": "tcp", "sourceIP": "192.168.1.88", "sourcePort": "50002", "host": "cdn.example.cn", "destinationIP": "114.114.114.114", "destinationPort": "443"},
            },
        ]
    }
    asyncio.run(collector.process_snapshot(snap1, now_ts=base_ts + 2))

    # Frame 2: conn-new grows (+500 up, +15000 down), conn-prestarted grows (+200 up, +3000 down)
    snap2 = {
        "connections": [
            {
                **snap1["connections"][0],
                "upload": 1500,
                "download": 20000,
            },
            {
                **snap1["connections"][1],
                "upload": 100_200,
                "download": 10_003_000,
            },
        ]
    }
    asyncio.run(collector.process_snapshot(snap2, now_ts=base_ts + 10))

    # Frame 3: conn-new closed, conn-prestarted still alive with +0 delta
    snap3 = {"connections": [snap2["connections"][1]]}
    asyncio.run(collector.process_snapshot(snap3, now_ts=base_ts + 20))
    assert "conn-new" not in collector._active_conns
    assert "conn-prestarted" in collector._active_conns

    collector.flush_to_db(now_ts=base_ts + 30)

    # Verify exact delta totals in SQLite (no pre-start 10MB spike!)
    rows = collector.db.query_all("SELECT domain_root, upload_bytes, download_bytes, conn_count FROM traffic_hourly ORDER BY domain_root")
    by_dom = {r["domain_root"]: r for r in rows}
    assert by_dom["googlevideo.com"]["upload_bytes"] == 1500
    assert by_dom["googlevideo.com"]["download_bytes"] == 20000
    assert by_dom["googlevideo.com"]["conn_count"] == 1
    assert by_dom["example.cn"]["upload_bytes"] == 200
    assert by_dom["example.cn"]["download_bytes"] == 3000
    assert by_dom["example.cn"]["conn_count"] == 0

    # Insert expired rows (older than 7d for 5m, older than 90d for hourly) and verify retention prune
    old_5m = int(base_ts) - RETENTION_5M_SEC - 3600
    old_hr = int(base_ts) - RETENTION_HOURLY_SEC - 7200
    collector.db.flush_deltas(
        [(old_5m, "DIRECT", 0, 10, 20, 1)],
        [(old_hr, "ip:1.2.3.4", "1.2.3.4", "", "", "old.test", "old.test", "final", "DIRECT", "DIRECT", 0, 10, 20, 1)],
    )
    del_5m, del_hr = collector.db.prune_expired(now_ts=base_ts + 30)
    assert del_5m == 1
    assert del_hr == 1


def test_generic_metered_tier_tag_filters_and_node_metadata(test_env):
    client = test_env["client"]
    app = test_env["app"]
    collector = app.state.traffic_collector
    vps = app.state.vps_monitor

    # Tag nodes via API: mark RackNerd as bulk + ["streaming-offload"], US-Premium-1 as premium + ["low-latency"]
    nodes = client.get("/api/nodes").json()["nodes"]
    rn_node = next(n for n in nodes if n["tag"] == "🇺🇸US-RackNerd")
    cn2_node = next(n for n in nodes if n["tag"] == "🇺🇸US-Premium-1")

    r1 = client.put(
        f"/api/nodes/{rn_node['id']}",
        json={
            "tag": rn_node["tag"],
            "type": rn_node["type"],
            "server": rn_node["server"],
            "server_port": rn_node["server_port"],
            "enabled": True,
            "note": rn_node["note"],
            "tier": "bulk",
            "tags": ["streaming-offload", "us"],
        },
    )
    assert r1.status_code == 200
    r2 = client.put(
        f"/api/nodes/{cn2_node['id']}",
        json={
            "tag": cn2_node["tag"],
            "type": cn2_node["type"],
            "server": cn2_node["server"],
            "server_port": cn2_node["server_port"],
            "enabled": True,
            "note": cn2_node["note"],
            "tier": "premium",
            "tags": ["low-latency", "us"],
        },
    )
    assert r2.status_code == 200

    # Configure a VPS monitor dynamically marking ONLY 🇺🇸US-Premium-1 as metered (zero hardcoding!)
    vps.save_monitors_raw([
        {
            "id": "bwh-us",
            "name": "BWH US",
            "node_name": "🇺🇸US-Premium-1",
            "provider": "kiwivm",
            "veid": "123",
            "api_key": "secret-key-test",
            "warn_threshold_pct": 80.0,
            "enabled": True,
        }
    ])

    now = time.time()
    hr = (int(now) // 3600) * 3600
    b5 = (int(now) // 300) * 300
    collector.db.flush_deltas(
        [
            (b5, "🇺🇸US-Premium-1", 1, 100, 900, 2),
            (b5, "🇺🇸US-RackNerd", 1, 200, 1800, 3),
            (b5, "DIRECT", 0, 50, 450, 1),
        ],
        [
            (hr, "container:docker-host-1:emby", "192.168.1.50", "docker-host-1", "emby", "themoviedb.org", "api.themoviedb.org", "rule_set=geosite-tmdb", "🚀 默认代理", "🇺🇸US-Premium-1", 1, 100, 900, 2),
            (hr, "container:docker-host-2:moviepilot-v2", "192.168.1.40", "docker-host-2", "moviepilot-v2", "googlevideo.com", "r1.googlevideo.com", "rule_set=geosite-youtube", "📺 流媒体", "🇺🇸US-RackNerd", 1, 200, 1800, 3),
            (hr, "ip:192.168.1.88", "192.168.1.88", "", "", "qq.com", "wx.qq.com", "rule_set=geosite-cn", "DIRECT", "DIRECT", 0, 50, 450, 1),
        ],
    )

    # scope=all
    s_all = client.get("/api/traffic/summary?range=24h&scope=all").json()
    assert s_all["kpis"]["total_bytes"] == 3500
    assert s_all["kpis"]["proxy_bytes"] == 3000
    assert s_all["kpis"]["direct_bytes"] == 500
    assert s_all["kpis"]["metered_bytes"] == 1000
    assert "streaming-offload" in s_all["available_tags"]
    assert s_all["metered_nodes"] == ["🇺🇸US-Premium-1"]

    # scope=metered -> only BWH US monitored node
    s_met = client.get("/api/traffic/summary?range=24h&scope=metered").json()
    assert s_met["kpis"]["total_bytes"] == 1000
    assert len(s_met["clients"]) == 1
    assert s_met["clients"][0]["display_name"] == "docker-host-1 · emby"

    # tier=bulk -> only RackNerd
    s_bulk = client.get("/api/traffic/summary?range=24h&tier=bulk").json()
    assert s_bulk["kpis"]["total_bytes"] == 2000
    assert s_bulk["outbounds"][0]["outbound"] == "🇺🇸US-RackNerd"

    # tag=low-latency -> only US-Premium-1
    s_tag = client.get("/api/traffic/summary?range=24h&tag=low-latency").json()
    assert s_tag["kpis"]["total_bytes"] == 1000
    assert s_tag["outbounds"][0]["outbound"] == "🇺🇸US-Premium-1"

    # scope=direct -> only DIRECT
    s_dir = client.get("/api/traffic/summary?range=24h&scope=direct").json()
    assert s_dir["kpis"]["total_bytes"] == 500


def test_leak_audit_with_geosite_and_quota_forecast(test_env):
    client = test_env["client"]
    app = test_env["app"]
    collector = app.state.traffic_collector
    ruleset_index = app.state.ruleset_index
    vps = app.state.vps_monitor

    # Load synthetic geosite.dat + Surge catalog
    dat = _build_synthetic_geosite_dat({
        "spotify": [(DOMAIN_ROOT, "scdn.co", []), (DOMAIN_ROOT, "spotify.com", [])],
        "geolocation-!cn": [(DOMAIN_ROOT, "scdn.co", [])],
    })
    ruleset_index.load_geosite_bytes(dat)
    ruleset_index.load_surge_catalog_names(["Spotify", "OpenAI"])

    now = time.time()
    # Populate 2 days of hourly traffic (48 hours ago + now) so sample_hours = 48.0 (2.0 days)
    hr_old = ((int(now) - 48 * 3600) // 3600) * 3600
    hr_now = (int(now) // 3600) * 3600
    GB = 1024 * 1024 * 1024

    collector.db.flush_deltas(
        [],
        [
            # Leaked Spotify CDN domain hitting `final` / 🐠 漏网之鱼 on metered node (20 GB over 2 days = 10 GB/day raw)
            (hr_old, "ip:192.168.1.88", "192.168.1.88", "", "", "scdn.co", "audio-ak.scdn.co", "final", "🐠 漏网之鱼", "🇺🇸US-Premium-1", 1, 0, 10 * GB, 5),
            (hr_now, "ip:192.168.1.88", "192.168.1.88", "", "", "scdn.co", "audio-ak.scdn.co", "final", "🐠 漏网之鱼", "🇺🇸US-Premium-1", 1, 0, 10 * GB, 5),
            # Normal non-leak YouTube traffic on same node (20 GB over 2 days = 10 GB/day raw)
            (hr_now, "container:docker-host-1:emby", "192.168.1.50", "docker-host-1", "emby", "googlevideo.com", "r2.googlevideo.com", "rule_set=geosite-youtube", "📺 流媒体", "🇺🇸US-Premium-1", 1, 0, 20 * GB, 10),
        ],
    )

    # 1. Leaks audit should detect scdn.co and suggest geosite:spotify + Surge: Spotify!
    leaks = client.get("/api/traffic/leaks?range=7d").json()
    assert leaks["geosite_ready"] is True
    assert leaks["total_leak_bytes"] == 20 * GB
    assert len(leaks["items"]) == 1
    item = leaks["items"][0]
    assert item["domain_root"] == "scdn.co"
    assert item["suggested_geosites"][0]["category"] == "spotify"
    assert item["suggested_geosites"][0]["surge_list"] == "Spotify"

    # 2. Quota forecast with 2x multiplier:
    # Observed 40 GB over ~2 days => ~20 GB/day raw => ~40 GB/day billed!
    # Plan = 500 GB, Used = 300 GB, Remaining = 200 GB, days_until_reset = 10 => projected = 300 + 400 = 700 GB (140%, will_exceed=True, days_to_exhaust ~= 5.0)!
    vps.save_monitors_raw([
        {
            "id": "bwh-us",
            "name": "BWH US CN2",
            "node_name": "🇺🇸US-Premium-1",
            "provider": "kiwivm",
            "veid": "999",
            "api_key": "synthetic-secret-key",
            "warn_threshold_pct": 80.0,
            "enabled": True,
        }
    ])
    vps.save_cache({
        "bwh-us": {
            "fetched_at_ts": now,
            "error": None,
            "usage": {
                "provider": "kiwivm",
                "plan_bytes": 500 * GB,
                "raw_used_bytes": 150 * GB,
                "used_bytes": 300 * GB,
                "remaining_bytes": 200 * GB,
                "used_pct": 60.0,
                "multiplier": 2.0,
                "next_reset_ts": int(now + 10 * 86400),
                "next_reset_iso": datetime.fromtimestamp(now + 10 * 86400, tz=timezone.utc).isoformat(),
                "days_until_reset": 10,
                "datacenter": "USCA_6",
                "location": "Los Angeles",
                "plan": "CN2 GIA",
                "hostname": "us.test",
                "suspended": False,
                "fetched_at": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
            },
        }
    })

    fc = client.get("/api/traffic/quota-forecast").json()
    assert len(fc["monitors"]) == 1
    m = fc["monitors"][0]
    assert m["will_exceed"] is True
    assert m["projected_pct"] > 120.0
    assert m["days_to_exhaust"] is not None and 4.0 <= m["days_to_exhaust"] <= 6.5
    assert len(m["top_clients"]) == 2
    assert len(m["top_domains"]) == 2
    assert "synthetic-secret-key" not in str(fc)


def test_device_alias_priority_and_live_enrichment(test_env):
    client = test_env["client"]
    app = test_env["app"]
    registry = app.state.device_registry
    collector = app.state.traffic_collector

    # WireGuard IP from SYNTHETIC_HOME_WG: 10.99.0.2 -> Synthetic MacBook (WG)
    res_wg = registry.resolve_ip("10.99.0.2")
    assert res_wg["source"] == "wireguard"
    assert "Synthetic MacBook" in res_wg["display_name"]

    # UniFi client overrides WireGuard & raw IP
    registry.set_unifi_clients_for_test({
        "192.168.1.88": {"name": "客厅 Mac mini", "hostname": "living-room-mini", "mac": "aa:bb:cc:dd:ee:ff", "source": "unifi-sta"},
        "10.99.0.2": {"name": "UniFi Override", "hostname": "mbp", "mac": "", "source": "unifi-sta"},
    })
    assert registry.resolve_ip("192.168.1.88")["display_name"] == "客厅 Mac mini"
    assert registry.resolve_ip("192.168.1.88")["source"] == "unifi"
    assert registry.resolve_ip("10.99.0.2")["display_name"] == "UniFi Override"

    # Manual alias has highest priority via REST API
    r_set = client.put("/api/traffic/devices/192.168.1.88", json={"alias": "主控 Mac mini", "note": "主力机"})
    assert r_set.status_code == 200
    assert r_set.json()["device"]["display_name"] == "主控 Mac mini"
    assert r_set.json()["device"]["source"] == "manual"

    # Enrich live connections endpoint (combining direct container IP + device registry)
    collector._direct_container_ips["192.168.1.40"] = ("docker-host-2", "moviepilot-v2", "br0")
    r_enr = client.post(
        "/api/traffic/enrich-connections",
        json={
            "connections": [
                {"id": "c1", "network": "tcp", "sourceIP": "192.168.1.88", "sourcePort": "50010", "destinationIP": "1.1.1.1", "destinationPort": "443"},
                {"id": "c2", "network": "tcp", "sourceIP": "192.168.1.40", "sourcePort": "50011", "destinationIP": "1.1.1.1", "destinationPort": "443"},
            ]
        },
    )
    assert r_enr.status_code == 200
    enr = r_enr.json()["results"]
    assert enr["c1"]["display_label"] == "主控 Mac mini"
    assert enr["c2"]["container_host"] == "docker-host-2"
    assert enr["c2"]["container_name"] == "moviepilot-v2"
    assert enr["c2"]["display_label"] == "docker-host-2 · moviepilot-v2"

    # Delete manual alias -> falls back cleanly to UniFi name
    r_del = client.delete("/api/traffic/devices/192.168.1.88")
    assert r_del.status_code == 200
    assert registry.resolve_ip("192.168.1.88")["display_name"] == "客厅 Mac mini"
    assert registry.resolve_ip("192.168.1.88")["source"] == "unifi"
