"""Tests for policy compilation, conflict analysis, domain simulator, and Quick Add."""
from __future__ import annotations

import copy

from app.compiler import analyze_conflicts, compile_policy, quick_add_rule, test_domain
from tests.conftest import SYNTHETIC_NODES


def test_compile_full_policy_structure(synthetic_policy):
    res = compile_policy(synthetic_policy)
    assert res.ok, f"Unexpected errors: {res.errors}"
    assert res.stats["scenes"] == 6
    assert res.stats["regions"] == 5
    assert res.stats["rules"] == len(synthetic_policy["routes"])
    assert res.rules_json["final"] == "🐠 漏网之鱼"
    assert any(r["id"] == "🐸 手动选择" for r in res.rules_json["regions"])
    assert any(r["id"] == "♻️ 自动选择" for r in res.rules_json["regions"])
    # DIRECT normalized to 🎯 全球直连
    dl_group = next(g for g in res.rules_json["groups"] if g["id"] == "⬇️ 下载")
    assert dl_group["children"][0] == "🎯 全球直连"


def test_domain_tester_inline_geosite_and_per_client(synthetic_policy):
    # 1. URL -> inline rule user-jp -> 🇯🇵 日本 -> JP-Premium-1 (Premium preferred over JP-Node-2)
    r1 = test_domain(synthetic_policy, "https://www.dmm.co.jp/digital/video?a=1", SYNTHETIC_NODES)
    assert r1["domain"] == "www.dmm.co.jp"
    assert r1["matched_rule"]["ident"] == "user-jp"
    assert r1["default_exit"] == "🇯🇵JP-Premium-1"
    assert r1["per_client"]["surge"]["exit"] == "🇯🇵JP-Premium-1"

    # 2. Gemini -> google-gemini (before google) -> 🧠 AI -> 🇺🇲 美国 -> US-Premium-1
    r2 = test_domain(synthetic_policy, "gemini.google.com", SYNTHETIC_NODES)
    assert r2["matched_rule"]["ident"] == "geosite:google-gemini"
    assert r2["chain"][0] == "🧠 AI"
    assert r2["default_exit"] == "🇺🇸US-Premium-1"

    # 3. UK Wi-Fi calling -> Surge has no compatible UK nodes (UK node is VLESS)
    r3 = test_domain(synthetic_policy, "epdg.epc.mnc010.mcc234.pub.3gppnetwork.org", SYNTHETIC_NODES)
    assert r3["matched_rule"]["ident"] == "user-uk"
    assert r3["per_client"]["singbox"]["exit"] == "🇬🇧UK-Node-1"
    assert r3["per_client"]["surge"]["status"] == "warn"


def test_quick_add_merge_and_new_inline_and_shadow_conflict(synthetic_policy):
    # Merge into existing user-us
    p1, info1 = quick_add_rule(
        synthetic_policy,
        {"mode": "merge_group", "group_tag": "user-us", "domain": "https://api.example-us.org/v1", "match_type": "domain_suffix"},
    )
    assert info1["added"] == ["api.example-us.org"]
    user_us = next(r for r in p1["routes"] if r.get("tag") == "user-us")
    assert "api.example-us.org" in user_us["domain_suffix"]

    # New inline rule
    p2, info2 = quick_add_rule(
        p1,
        {"mode": "new_inline", "domain": "sub.dmm.co.jp", "to": "🇺🇲 美国", "tag": "user-override-sub", "match_type": "domain"},
    )
    assert info2["action"] == "new_inline"
    assert any(r.get("tag") == "user-override-sub" for r in p2["routes"])

    # Create intentional shadow conflicts:
    # a) Put google-gemini AFTER google
    p_bad = copy.deepcopy(synthetic_policy)
    idx_gem = next(i for i, r in enumerate(p_bad["routes"]) if r.get("geosite") == "google-gemini")
    gem_rule = p_bad["routes"].pop(idx_gem)
    idx_goo = next(i for i, r in enumerate(p_bad["routes"]) if r.get("geosite") == "google")
    p_bad["routes"].insert(idx_goo + 1, gem_rule)

    # b) Put a shadowed inline rule after user-jp
    p_bad["routes"].append({"tag": "shadowed-jp", "domain_suffix": ["sub.dmm.co.jp"], "to": "🇺🇲 美国"})

    # c) Add a geosite without Surge mapping
    p_bad["routes"].insert(0, {"geosite": "nonexistent-surge-cat", "to": "🇺🇲 美国"})

    conflicts = analyze_conflicts(p_bad)
    codes = {c["code"] for c in conflicts}
    assert "shadowed_geosite" in codes
    assert "shadowed_inline" in codes
    assert "missing_surge_source" in codes
