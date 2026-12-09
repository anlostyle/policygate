"""End-to-end API tests: nodes CRUD, policy edits, SSE preview/publish, /sub auth & draft isolation, legacy route, git rollback."""
from __future__ import annotations

import json
import yaml


def _parse_sse(text: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    cur_event = ""
    cur_data = []
    for line in text.splitlines():
        if line.startswith("event: "):
            cur_event = line[7:].strip()
        elif line.startswith("data: "):
            cur_data.append(line[6:])
        elif line == "" and cur_event:
            events.append((cur_event, json.loads("\n".join(cur_data))))
            cur_event = ""
            cur_data = []
    return events


def test_nodes_crud_and_secret_masking(test_env):
    client = test_env["client"]

    # List nodes -> verify zero secret leakage
    r = client.get("/api/nodes")
    assert r.status_code == 200
    body = r.json()
    assert len(body["nodes"]) == 6
    raw_text = json.dumps(body)
    assert "synthetic-trojan-pass" not in raw_text
    assert "11111111-2222-3333-4444-555555555555" not in raw_text
    assert "SYNTHETIC_REALITY_PBK" not in raw_text

    # Import URI
    uri = "trojan://new-secret-pw@sg.example.test:443?sni=sg.example.test#%F0%9F%87%B8%F0%9F%87%ACSG-Test-1"
    r_imp = client.post("/api/nodes/import-uri", json={"uris": uri})
    assert r_imp.status_code == 200
    assert "new-secret-pw" not in r_imp.text
    new_id = r_imp.json()["imported_ids"][0]
    sg_region = next(reg for reg in r_imp.json()["regions_preview"] if reg["name"] == "🇸🇬 狮城")
    assert "🇸🇬SG-Test-1" in sg_region["matched_all"]

    # Toggle disabled -> disappears from region preview
    r_tog = client.patch(f"/api/nodes/{new_id}/toggle", json={"enabled": False})
    assert r_tog.status_code == 200
    sg_region2 = next(reg for reg in r_tog.json()["regions_preview"] if reg["name"] == "🇸🇬 狮城")
    assert sg_region2["matched_all"] == []

    # Delete
    r_del = client.delete(f"/api/nodes/{new_id}")
    assert r_del.status_code == 200
    assert len(r_del.json()["nodes"]) == 6

    # Subscription links masked by default, revealable explicitly
    r_links = client.get("/api/nodes/subscription-links")
    assert r_links.status_code == 200
    assert "test-sub-token-xyz123" not in r_links.text
    assert "<TOKEN>" in r_links.text

    r_rev = client.get("/api/nodes/subscription-links?reveal=true")
    assert r_rev.status_code == 200
    assert "test-sub-token-xyz123" in r_rev.text


def test_full_preview_publish_sub_isolation_and_rollback(test_env):
    client = test_env["client"]

    # Before first publish, /sub returns 503 (after auth)
    assert client.get("/sub").status_code == 401
    assert client.get("/sub?token=wrong-token").status_code == 403
    assert client.get("/sub?token=test-sub-token-xyz123").status_code == 503

    # 1. Run Preview SSE
    r_prev = client.post("/api/publish/preview", json={"check_remote": False, "check_router": False})
    assert r_prev.status_code == 200
    prev_events = _parse_sse(r_prev.text)
    prev_result = next(d for ev, d in prev_events if ev == "result")
    assert prev_result["passed"] is True
    assert prev_result["applied"] is False
    assert prev_result["diff"]["sizes"]["singbox"]["draft"] > 500

    # Still 503 because preview does not publish
    assert client.get("/sub?token=test-sub-token-xyz123").status_code == 503

    # 2. Publish v1
    r_pub1 = client.post(
        "/api/publish/apply",
        json={"message": "Release v1", "check_remote": False, "check_router": False, "reload_momo": False},
    )
    assert r_pub1.status_code == 200
    pub1 = next(d for ev, d in _parse_sse(r_pub1.text) if ev == "result")
    assert pub1["passed"] is True and pub1["applied"] is True
    sha_v1 = pub1["commit_sha"]

    # Verify /sub across targets, UA detection, device WG, and legacy route
    sub_sb = client.get("/sub?token=test-sub-token-xyz123&target=singbox")
    assert sub_sb.status_code == 200
    sb_json = sub_sb.json()
    assert "outbounds" in sb_json

    sub_clash_ua = client.get("/sub?token=test-sub-token-xyz123", headers={"User-Agent": "ClashVerge/2.0"})
    assert sub_clash_ua.status_code == 200
    assert "proxy-groups" in yaml.safe_load(sub_clash_ua.text)

    sub_surge_mbp = client.get(
        "/sub?token=test-sub-token-xyz123&device=mbp",
        headers={"User-Agent": "Surge/5.0"},
    )
    assert sub_surge_mbp.status_code == 200
    assert "[WireGuard HomeWG]" in sub_surge_mbp.text
    assert "self-ip = 10.99.0.2" in sub_surge_mbp.text

    # Legacy route compatibility (/share/file/proxy-config and /api/file/proxy-config)
    assert client.get("/wrong-prefix/share/file/proxy-config?target=clash").status_code == 403
    assert client.get("/legacy-secret-path-999/share/file/proxy-config?token=bad-tok&target=clash").status_code == 403
    leg = client.get("/legacy-secret-path-999/share/file/proxy-config?token=test-sub-token-xyz123&target=clash&device=mbp")
    assert leg.status_code == 200
    assert "🏠 WG" in leg.text
    leg_api = client.get("/legacy-secret-path-999/api/file/proxy-config?target=clash&device=mbp")
    assert leg_api.status_code == 200
    assert "🏠 WG" in leg_api.text

    # 3. Edit draft via Quick Add -> verify STRICT DRAFT ISOLATION on /sub!
    r_qa = client.post(
        "/api/policy/quick-add",
        json={"mode": "merge_group", "group_tag": "user-us", "domain": "draft-only-domain.example.com"},
    )
    assert r_qa.status_code == 200
    assert r_qa.json()["dirty"] is True

    # /sub MUST NOT contain draft-only-domain.example.com before publishing
    sub_before_pub = client.get("/sub?token=test-sub-token-xyz123&target=surge")
    assert "draft-only-domain.example.com" not in sub_before_pub.text

    # 4. Publish v2 with blank message -> auto-generates concise Chinese commit message from diff
    r_pub2 = client.post(
        "/api/publish/apply",
        json={"message": "", "check_remote": False, "check_router": False, "reload_momo": False},
    )
    pub2 = next(d for ev, d in _parse_sse(r_pub2.text) if ev == "result")
    assert pub2["applied"] is True
    assert pub2["commit_sha"] != sha_v1

    # Now /sub MUST contain draft-only-domain.example.com
    sub_after_pub = client.get("/sub?token=test-sub-token-xyz123&target=surge")
    assert "draft-only-domain.example.com" in sub_after_pub.text

    # 5. Check Git history & rollback to sha_v1 with auto_publish=True
    hist = client.get("/api/history").json()
    shas = [c["sha"] for c in hist["commits"]]
    assert sha_v1 in shas
    assert pub2["commit_sha"] in shas
    pub2_commit = next(c for c in hist["commits"] if c["sha"] == pub2["commit_sha"])
    assert pub2_commit["message"] != "" and pub2_commit["message"] != "Update routing policy"

    r_detail = client.get(f"/api/history/{sha_v1}")
    assert r_detail.status_code == 200
    assert "draft-only-domain.example.com" not in r_detail.json()["policy_yaml"]

    r_rb = client.post(f"/api/history/{sha_v1}/rollback", json={"auto_publish": True, "reload_momo": False})
    assert r_rb.status_code == 200
    assert r_rb.json()["published"] is True

    # /sub is back to v1 without draft-only-domain.example.com
    sub_after_rb = client.get("/sub?token=test-sub-token-xyz123&target=surge")
    assert "draft-only-domain.example.com" not in sub_after_rb.text

    # 6. No-op publish protection: when draft & nodes match live, apply skips publish and adds no Git commit
    commits_before_noop = client.get("/api/history").json()["commits"]
    r_noop = client.post(
        "/api/publish/apply",
        json={"message": "", "check_remote": False, "check_router": False, "reload_momo": True},
    )
    noop_res = next(d for ev, d in _parse_sse(r_noop.text) if ev == "result")
    assert noop_res["passed"] is True
    assert noop_res["applied"] is False
    assert noop_res["no_changes"] is True
    assert noop_res["momo_reloaded"] is False
    commits_after_noop = client.get("/api/history").json()["commits"]
    assert len(commits_after_noop) == len(commits_before_noop)

    # 7. Node-only edit (without touching policy.yaml) sets dirty=True, diff.nodes_changed=True, and publishes cleanly
    nodes_list = client.get("/api/nodes").json()["nodes"]
    target_node_id = nodes_list[0]["id"]
    r_tog = client.patch(f"/api/nodes/{target_node_id}/toggle", json={"enabled": False})
    assert r_tog.status_code == 200
    assert client.get("/api/status").json()["dirty"] is True
    diff_after_node = client.get("/api/publish/diff").json()["diff"]
    assert diff_after_node["has_changes"] is True
    assert diff_after_node["nodes_changed"] is True

    r_pub_node = client.post(
        "/api/publish/apply",
        json={"message": "", "check_remote": False, "check_router": False, "reload_momo": False},
    )
    pub_node = next(d for ev, d in _parse_sse(r_pub_node.text) if ev == "result")
    assert pub_node["passed"] is True
    assert pub_node["applied"] is True
    latest_commit = client.get("/api/history").json()["commits"][0]
    assert latest_commit["message"] == "更新代理节点配置"
    assert client.get("/api/status").json()["dirty"] is False
