"""Unit and API tests for optional IPTV multicast M3U builder and feature gating."""
from __future__ import annotations

from app.iptv import IPTVService, transform_m3u

SAMPLE_UPSTREAM_M3U = """#EXTM3U x-tvg-url="https://epg.example/e.xml"
#EXTINF:-1 tvg-name="东方影视HD" group-title="上海",东方影视HD
udp://@233.18.204.50:5140
#EXTINF:-1 tvg-name="其他台HD" group-title="其他",其他台HD
udp://@233.18.204.99:5140
#EXTINF:-1 tvg-name="忽略的组播" group-title="其他",忽略的组播
udp://@239.1.1.1:5140
#EXTINF:-1 tvg-name="北京卫视HD" group-title="卫视",北京卫视HD
udp://@233.18.204.101:5140
#EXTINF:-1 tvg-name="CCTV-5+HD" group-title="央视",CCTV-5+HD
udp://@233.18.204.10:5140
#EXTINF:-1 tvg-name="CCTV-1HD" group-title="央视",CCTV-1HD
udp://@233.18.204.1:5140
#EXTINF:-1 tvg-name="CCTV-4K" group-title="央视",CCTV-4K
udp://@233.18.204.18:5140
#EXTINF:-1 tvg-name="广东卫视hd" group-title="卫视",广东卫视hd
udp://@233.18.204.102:5140
#EXTINF:-1 tvg-name="CGTN" group-title="央视",CGTN
udp://@233.18.204.19:5140
#EXTINF:-1 tvg-name="CCTV-17" group-title="央视",CCTV-17
udp://@233.18.204.17:5140
"""


def test_transform_m3u_grouping_sorting_nohd_and_hdr_variants():
    out = transform_m3u(SAMPLE_UPSTREAM_M3U, msd="192.168.1.4:7088")
    assert out.endswith("\n")
    lines = out.splitlines()
    assert lines[0] == '#EXTM3U x-tvg-url="https://epg.example/e.xml"'

    assert "忽略的组播" not in out
    assert "239.1.1.1" not in out

    pairs = []
    for i, line in enumerate(lines):
        if line.startswith("#EXTINF:"):
            assert lines[i - 1] == ""
            pairs.append((line, lines[i + 1]))

    names = [info.rsplit(",", 1)[1] for info, _ in pairs]
    assert names == [
        "CCTV-1",
        "CCTV-5+",
        "CCTV-17",
        "CCTV-4K",
        "CGTN",
        "北京卫视",
        "北京卫视4K HDR",
        "广东卫视",
        "广东卫视4K HDR",
        "东方影视",
        "其他台",
        "深圳卫视4K HDR",
    ]

    bj_hdr = next((info, url) for info, url in pairs if info.endswith(",北京卫视4K HDR"))
    assert 'tvg-name="北京卫视4K HDR"' in bj_hdr[0]
    assert bj_hdr[1] == "http://192.168.1.4:7088/udp/233.18.204.209:5140"

    sz_hdr = next((info, url) for info, url in pairs if info.endswith(",深圳卫视4K HDR"))
    assert sz_hdr[0] == '#EXTINF:-1 group-title="卫视",深圳卫视4K HDR'
    assert sz_hdr[1] == "http://192.168.1.4:7088/udp/233.18.204.219:5140"


def test_iptv_disabled_by_default_and_feature_flags(test_env):
    client = test_env["client"]
    feat = client.get("/api/features").json()
    assert feat["iptv_enabled"] is False
    assert feat["conn_agents_configured"] is False
    assert feat["unifi_configured"] is False

    st = client.get("/api/iptv/status").json()
    assert st["enabled"] is False
    assert st["playlist_url"] == ""
    assert client.get("/iptv/playlist.m3u").status_code == 404
    assert client.post("/api/iptv/refresh").status_code == 404


def test_iptv_endpoints_when_enabled_cache_fallback_and_legacy_route(test_env, monkeypatch):
    client = test_env["client"]
    app = test_env["app"]
    iptv_svc = IPTVService(
        data_dir=test_env["data_dir"],
        msd="192.168.1.4:7088",
        source_url="https://epg.example.test/iptv.m3u",
    )
    app.state.iptv = iptv_svc

    calls = {"n": 0, "fail": False}

    async def fake_fetch():
        calls["n"] += 1
        if calls["fail"]:
            raise RuntimeError("upstream timeout")
        return SAMPLE_UPSTREAM_M3U

    monkeypatch.setattr(iptv_svc, "_fetch_upstream", fake_fetch)

    assert client.get("/api/features").json()["iptv_enabled"] is True

    st0 = client.get("/api/iptv/status").json()
    assert st0["enabled"] is True
    assert st0["cached"] is False

    r1 = client.get("/iptv/playlist.m3u")
    assert r1.status_code == 200
    assert r1.headers["x-iptv-cache"] == "refreshed"
    assert "北京卫视4K HDR" in r1.text
    assert calls["n"] == 1

    r2 = client.get("/iptv/playlist.m3u")
    assert r2.status_code == 200
    assert r2.headers["x-iptv-cache"] == "hit"
    assert calls["n"] == 1

    assert client.get("/wrong-prefix/share/file/playlist.m3u").status_code == 403
    for legacy_path in (
        "/legacy-secret-path-999/share/file/playlist.m3u",
        "/legacy-secret-path-999/api/file/playlist.m3u",
        "/legacy-secret-path-999/download/file/playlist.m3u",
    ):
        r_leg = client.get(legacy_path)
        assert r_leg.status_code == 200
        assert r_leg.text == r1.text

    r3 = client.get("/iptv/playlist.m3u?refresh=1")
    assert r3.status_code == 200
    assert r3.headers["x-iptv-cache"] == "refreshed"
    assert calls["n"] == 2

    calls["fail"] = True
    r_fb = client.post("/api/iptv/refresh")
    assert r_fb.status_code == 200
    assert r_fb.json()["cache"] == "stale_fallback"
    assert r_fb.json()["channel_count"] == 12
    assert "upstream timeout" in (r_fb.json()["last_error"] or "")
