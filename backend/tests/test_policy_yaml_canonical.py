"""Tests for canonical policy.yaml normalization on init/migration and noise-free canonical diffs."""
from __future__ import annotations

import yaml

from app.compiler import compile_policy
from app.store import PolicyStore, canonicalize_policy_yaml, dump_policy_yaml
from app.validator import compute_structured_diff

HAND_FORMATTED_POLICY = """# Hand-maintained routing policy with comments and flow-style maps
version: 1

settings:
  gh_proxy: ""

regions:
  probe_interval: 60s
  list:
    - { name: 🇭🇰 香港, filter: '(?i)港|HK|Hong\\s*Kong' }
    - { name: 🇯🇵 日本, filter: '(?i)日|JP|Japan' }
  auto_interval: 10m
  auto_tolerance: 100

scenes:
  - name: 🚀 默认代理
    options: [🇭🇰 香港, 🇯🇵 日本, 🐸 手动选择]
  - name: 🐠 漏网之鱼
    options: [🚀 默认代理, DIRECT]

routes:
  # Direct domains
  - { tag: user-direct, domain_suffix: [speedtest.im], to: DIRECT }
  - { geosite: google, to: 🚀 默认代理 }
  - { geosite: cn, to: DIRECT }

final: 🐠 漏网之鱼

dns:
  servers:
    local: { type: udp, server: 223.5.5.5 }
    foreign: { type: https, server: 8.8.8.8, detour: 🚀 默认代理 }
  rules:
    - { clash_mode: direct, server: local }
  final: foreign
  strategy: ipv4_only

devices: {}
"""


def test_canonical_diff_eliminates_flow_style_and_comment_noise():
    live_obj = yaml.safe_load(HAND_FORMATTED_POLICY)
    draft_obj = yaml.safe_load(HAND_FORMATTED_POLICY)
    draft_obj["routes"][0]["domain_suffix"].append("example.org")

    draft_yaml = dump_policy_yaml(draft_obj)
    live_rules = compile_policy(live_obj).rules_json
    draft_rules = compile_policy(draft_obj).rules_json

    diff = compute_structured_diff(
        draft_rules=draft_rules,
        draft_yaml=draft_yaml,
        live_rules=live_rules,
        live_yaml=HAND_FORMATTED_POLICY,
    )

    assert diff["has_changes"] is True
    yaml_diff = diff["yaml_diff"]
    added_lines = [line for line in yaml_diff.splitlines() if line.startswith("+") and not line.startswith("+++")]
    removed_lines = [line for line in yaml_diff.splitlines() if line.startswith("-") and not line.startswith("---")]

    assert added_lines == ["+  - example.org"]
    assert removed_lines == []
    assert "regions:" not in yaml_diff
    assert "probe_interval" not in yaml_diff


def test_semantically_identical_flow_vs_block_yaml_has_empty_diff_and_clean_dirty_flag(tmp_path):
    store = PolicyStore(tmp_path / "data", tmp_path / "secrets")
    parsed = yaml.safe_load(HAND_FORMATTED_POLICY)
    block_yaml = dump_policy_yaml(parsed)
    rules = compile_policy(parsed).rules_json

    # Simulate an existing deployment whose live/policy.yaml is hand-formatted flow-style
    store.publish_live_atomic(HAND_FORMATTED_POLICY, rules, {"singbox": "{}", "clash": "", "surge": ""}, "seed live")
    # Re-write draft in canonical block style (semantically identical)
    store.write_draft_policy(parsed)

    assert store.is_draft_dirty() is False

    diff = compute_structured_diff(
        draft_rules=rules,
        draft_yaml=block_yaml,
        live_rules=rules,
        live_yaml=HAND_FORMATTED_POLICY,
    )
    assert diff["yaml_diff"] == ""
    assert diff["has_changes"] is False


def test_invalid_yaml_diff_falls_back_gracefully():
    broken_draft = "version: 1\nroutes: [unclosed\n"
    diff = compute_structured_diff(
        draft_rules={"groups": [], "rules": [], "final": ""},
        draft_yaml=broken_draft,
        live_rules={"groups": [], "rules": [], "final": ""},
        live_yaml=HAND_FORMATTED_POLICY,
    )
    assert diff["has_changes"] is True
    assert "+routes: [unclosed" in diff["yaml_diff"]
    assert canonicalize_policy_yaml(broken_draft) is None


def test_first_time_bootstrap_normalizes_starter_and_migrated_policy(tmp_path):
    # 1. Brand-new install seeds canonical starter policy
    fresh_store = PolicyStore(tmp_path / "fresh_data", tmp_path / "fresh_secrets")
    starter_raw = fresh_store.read_draft_yaml()
    starter_obj = yaml.safe_load(starter_raw)
    assert starter_raw == dump_policy_yaml(starter_obj)
    assert "{ name:" not in starter_raw

    # 2. Fresh DATA_DIR with pre-copied hand-formatted policy.yaml (before .git exists)
    mig_data = tmp_path / "mig_data"
    mig_data.mkdir(parents=True)
    (mig_data / "policy.yaml").write_text(HAND_FORMATTED_POLICY, encoding="utf-8")
    (mig_data / "live").mkdir(parents=True)
    (mig_data / "live" / "policy.yaml").write_text(HAND_FORMATTED_POLICY, encoding="utf-8")

    mig_store = PolicyStore(mig_data, tmp_path / "mig_secrets")
    expected_canonical = dump_policy_yaml(yaml.safe_load(HAND_FORMATTED_POLICY))
    assert mig_store.read_draft_yaml() == expected_canonical
    assert mig_store.read_live_yaml() == expected_canonical
    # Initial git commit is already canonical too
    commits = mig_store.git_log(limit=5)
    assert commits
    assert mig_store.git_show_policy(commits[0]["sha"]) == expected_canonical

    # 3. Re-initializing an already-initialized DATA_DIR never silently overwrites unpublished draft
    custom_draft = "# custom unpublished note\n" + expected_canonical
    (mig_data / "policy.yaml").write_text(custom_draft, encoding="utf-8")
    reopened = PolicyStore(mig_data, tmp_path / "mig_secrets")
    assert reopened.read_draft_yaml() == custom_draft


def test_api_publish_diff_is_clean_against_hand_formatted_live_policy(test_env):
    client = test_env["client"]
    store = test_env["app"].state.store

    parsed = yaml.safe_load(HAND_FORMATTED_POLICY)
    rules = compile_policy(parsed).rules_json
    # Seed hand-formatted live/policy.yaml + canonical draft
    store.publish_live_atomic(HAND_FORMATTED_POLICY, rules, {"singbox": "{}", "clash": "", "surge": ""}, "legacy live")
    store.write_draft_policy(parsed)

    # Semantically identical -> clean diff, not dirty
    r_clean = client.get("/api/publish/diff")
    assert r_clean.status_code == 200
    assert r_clean.json()["dirty"] is False
    assert r_clean.json()["diff"]["has_changes"] is False
    assert r_clean.json()["diff"]["yaml_diff"] == ""

    # Add 1 domain via UI policy update -> diff shows ONLY that 1 added domain
    updated = yaml.safe_load(HAND_FORMATTED_POLICY)
    updated["routes"][0]["domain_suffix"].append("new-domain.example")
    r_put = client.put("/api/policy", json={"policy": updated})
    assert r_put.status_code == 200
    assert r_put.json()["dirty"] is True

    r_diff = client.get("/api/publish/diff")
    assert r_diff.status_code == 200
    yaml_diff = r_diff.json()["diff"]["yaml_diff"]
    added = [line for line in yaml_diff.splitlines() if line.startswith("+") and not line.startswith("+++")]
    removed = [line for line in yaml_diff.splitlines() if line.startswith("-") and not line.startswith("---")]
    assert added == ["+  - new-domain.example"]
    assert removed == []
