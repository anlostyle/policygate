"""Unit and API tests for geosite.dat protobuf decoder, reverse lookup, Surge catalog, and real test_domain."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.compiler import test_domain
from app.ruleset_index import (
    DOMAIN_FULL,
    DOMAIN_PLAIN,
    DOMAIN_REGEX,
    DOMAIN_ROOT,
    RulesetIndex,
    compute_next_refresh_at,
    decode_geosite_dat,
)
from tests.conftest import SYNTHETIC_NODES


# --- Minimal protobuf encoder matching V2Ray GeoSiteList schema for synthetic tests ---

def _encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _ld(field_num: int, payload: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(payload)) + payload


def _vi(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _build_synthetic_geosite_dat(spec: dict[str, list[tuple[int, str, list[str]]]]) -> bytes:
    chunks = []
    for cat, domains in spec.items():
        entry_parts = [_ld(1, cat.encode("utf-8"))]
        for dtype, val, attrs in domains:
            d_parts = []
            if dtype != 0:
                d_parts.append(_vi(1, dtype))
            d_parts.append(_ld(2, val.encode("utf-8")))
            for a in attrs:
                d_parts.append(_ld(3, _ld(1, a.encode("utf-8"))))
            entry_parts.append(_ld(2, b"".join(d_parts)))
        chunks.append(_ld(1, b"".join(entry_parts)))
    return b"".join(chunks)


SYNTHETIC_GEOSITE_SPEC: dict[str, list[tuple[int, str, list[str]]]] = {
    "anthropic": [
        (DOMAIN_ROOT, "anthropic.com", []),
        (DOMAIN_ROOT, "claude.ai", []),
        (DOMAIN_FULL, "api.claude.ai", []),
    ],
    "category-ai-!cn": [
        (DOMAIN_ROOT, "claude.ai", []),
        (DOMAIN_ROOT, "openai.com", []),
        (DOMAIN_ROOT, "anthropic.com", []),
        (DOMAIN_ROOT, "perplexity.ai", []),
    ],
    "bilibili": [
        (DOMAIN_ROOT, "bilibili.com", []),
        (DOMAIN_ROOT, "b23.tv", []),
        (DOMAIN_PLAIN, "bilivideo", []),
    ],
    "netflix": [
        (DOMAIN_ROOT, "netflix.com", []),
        (DOMAIN_REGEX, r"^nflxvideo\d*\.net$", []),
    ],
    "category-game-platforms-download": [
        (DOMAIN_ROOT, "blzddist1-a.akamaihd.net", []),
    ],
    "steam": [
        (DOMAIN_ROOT, "steampowered.com", []),
        (DOMAIN_ROOT, "steamcommunity.com", []),
        (DOMAIN_ROOT, "steamcontent.com", ["cn"]),
        (DOMAIN_ROOT, "steamchina.com", ["cn"]),
    ],
    "geolocation-!cn": [
        (DOMAIN_ROOT, "claude.ai", []),
        (DOMAIN_ROOT, "netflix.com", []),
        (DOMAIN_ROOT, "steampowered.com", []),
        (DOMAIN_ROOT, "unlisted-foreign.example", []),
    ],
    "cn": [
        (DOMAIN_ROOT, "bilibili.com", []),
        (DOMAIN_ROOT, "b23.tv", []),
        (DOMAIN_ROOT, "steamcontent.com", []),
    ],
}

SYNTHETIC_SURGE_CATALOG = [
    "Anthropic",
    "BiliBili",
    "Claude",
    "Gemini",
    "Netflix",
    "OpenAI",
    "Spotify",
    "Steam",
    "SteamCN",
]


def test_protobuf_decode_and_attr_matching(tmp_path):
    raw = _build_synthetic_geosite_dat(SYNTHETIC_GEOSITE_SPEC)
    decoded = decode_geosite_dat(raw)
    assert set(decoded.keys()) == set(SYNTHETIC_GEOSITE_SPEC.keys())
    assert len(decoded["steam"]) == 4

    idx = RulesetIndex(tmp_path)
    idx.load_geosite_bytes(raw)
    idx.load_surge_catalog_names(SYNTHETIC_SURGE_CATALOG)

    assert idx.is_geosite_ready is True
    assert idx.is_surge_ready is True

    # @cn attribute filtering
    ok_cn, detail_cn = idx.match_category("steam@cn", "cdn.steamcontent.com")
    assert ok_cn is True
    assert "suffix: steamcontent.com" in detail_cn

    ok_not_cn, _ = idx.match_category("steam@cn", "store.steampowered.com")
    assert ok_not_cn is False

    # @!cn negated attribute filtering
    ok_non_cn, _ = idx.match_category("steam@!cn", "store.steampowered.com")
    assert ok_non_cn is True
    ok_non_cn_2, _ = idx.match_category("steam@!cn", "steamcontent.com")
    assert ok_non_cn_2 is False

    # Regex & keyword matching
    ok_rx, detail_rx = idx.match_category("netflix", "nflxvideo2.net")
    assert ok_rx is True and "regex:" in detail_rx
    ok_kw, detail_kw = idx.match_category("bilibili", "upos-sz-bilivideo-cdn.example.com")
    assert ok_kw is True and "keyword:" in detail_kw


def test_reverse_lookup_specificity_and_real_test_domain(tmp_path, synthetic_policy):
    raw = _build_synthetic_geosite_dat(SYNTHETIC_GEOSITE_SPEC)
    idx = RulesetIndex(tmp_path)
    idx.load_geosite_bytes(raw)
    idx.load_surge_catalog_names(SYNTHETIC_SURGE_CATALOG)

    # Reverse lookup for claude.ai: specific (anthropic, category-ai-!cn) sorted before broad (geolocation-!cn)
    lookup = idx.lookup_domain("https://claude.ai/chats", policy=synthetic_policy)
    spec_cats = [x["category"] for x in lookup["specific"]]
    broad_cats = [x["category"] for x in lookup["broad"]]
    assert spec_cats[0] == "anthropic"  # smaller domain_count (3) than category-ai-!cn (4)
    assert "category-ai-!cn" in spec_cats
    assert "geolocation-!cn" in broad_cats

    anth = next(x for x in lookup["specific"] if x["category"] == "anthropic")
    assert anth["surge_list"] == "Anthropic"
    assert anth["needs_explicit_surge"] is True
    assert anth["in_policy"] is False

    ai_cat = next(x for x in lookup["specific"] if x["category"] == "category-ai-!cn")
    assert ai_cat["in_policy"] is True
    assert ai_cat["surge_builtin"] is True

    # Real test_domain with geosite.dat index:
    # 1. steamcontent.com matches steam@cn (or category-game-platforms-download) -> ⬇️ 下载
    r_steam_cn = test_domain(synthetic_policy, "cdn.steamcontent.com", SYNTHETIC_NODES, ruleset_index=idx)
    assert r_steam_cn["index_backed"] is True
    assert r_steam_cn["matched_rule"]["ident"] == "geosite:steam@cn"
    assert "geosite.dat 实测命中" in r_steam_cn["match_detail"]
    assert r_steam_cn["target"] == "⬇️ 下载"

    # 2. store.steampowered.com skips steam@cn and matches geosite:steam -> 🚀 默认代理
    r_steam = test_domain(synthetic_policy, "store.steampowered.com", SYNTHETIC_NODES, ruleset_index=idx)
    assert r_steam["matched_rule"]["ident"] == "geosite:steam"
    assert r_steam["target"] == "🚀 默认代理"

    # 3. nflxvideo9.net matches netflix regex -> 📺 流媒体
    r_nf = test_domain(synthetic_policy, "nflxvideo9.net", SYNTHETIC_NODES, ruleset_index=idx)
    assert r_nf["matched_rule"]["ident"] == "geosite:netflix"
    assert r_nf["target"] == "📺 流媒体"


def test_rulesets_api_endpoints(test_env, monkeypatch):
    client = test_env["client"]
    idx: RulesetIndex = test_env["app"].state.ruleset_index
    idx.load_geosite_bytes(_build_synthetic_geosite_dat(SYNTHETIC_GEOSITE_SPEC))
    idx.load_surge_catalog_names(SYNTHETIC_SURGE_CATALOG)

    # 1. Status
    st = client.get("/api/rulesets/status")
    assert st.status_code == 200
    body = st.json()
    assert body["geosite_ready"] is True
    assert body["geosite_categories"] == len(SYNTHETIC_GEOSITE_SPEC)
    assert body["surge_lists"] == len(SYNTHETIC_SURGE_CATALOG)

    # 2. Search by name (fuzzy)
    s_name = client.get("/api/rulesets/search?q=bili").json()
    assert s_name["by_name"][0]["category"] == "bilibili"
    assert s_name["by_name"][0]["surge_list"] == "BiliBili"

    # 3. Search by domain content
    s_dom = client.get("/api/rulesets/search?q=b23.tv").json()
    assert s_dom["normalized_domain"] == "b23.tv"
    assert s_dom["by_content"]["specific"][0]["category"] == "bilibili"
    assert s_dom["by_content"]["broad"][0]["category"] == "cn"

    # 4. Preview geosite category with filter
    prev = client.get("/api/rulesets/geosite/anthropic?q=claude").json()
    assert prev["category"] == "anthropic"
    assert prev["domain_count"] == 3
    assert prev["filtered_count"] == 2
    assert prev["surge_list"] == "Anthropic"

    # 5. test-domain endpoint includes index_backed & matching_rulesets
    td = client.post("/api/policy/test-domain", json={"query": "claude.ai"}).json()
    assert td["index_backed"] is True
    assert td["matched_rule"]["ident"] == "geosite:category-ai-!cn"
    assert any(x["category"] == "anthropic" for x in td["matching_rulesets"]["specific"])

    # 6. verify-surge endpoint (mocked HTTP)
    async def fake_verify(surge_list: str, domain: str | None = None):
        return {
            "surge_list": surge_list,
            "exists": True,
            "status": 200,
            "url": f"https://example.test/{surge_list}.list",
            "rule_count": 12,
            "domain": domain,
            "domain_matched": True,
            "matched_line": "DOMAIN-SUFFIX,claude.ai",
            "sample_rules": ["DOMAIN-SUFFIX,claude.ai"],
        }

    monkeypatch.setattr(idx, "verify_surge_list", fake_verify)
    vs = client.post("/api/rulesets/verify-surge", json={"surge_list": "Anthropic", "domain": "claude.ai"})
    assert vs.status_code == 200
    assert vs.json()["domain_matched"] is True

    # 7. Auto-refresh status metadata
    idx.configure_auto_refresh(True, "04:30")
    st2 = client.get("/api/rulesets/status").json()
    assert st2["auto_refresh_enabled"] is True
    assert st2["auto_refresh_time"] == "04:30"
    assert st2["next_auto_refresh_at"] is not None


def test_compute_next_refresh_at_before_and_after():
    sh_tz = timezone(timedelta(hours=8))

    # Before 04:30 -> same day 04:30
    now_before = datetime(2026, 11, 30, 3, 15, 0, tzinfo=sh_tz)
    nxt1 = compute_next_refresh_at("04:30", now=now_before)
    assert nxt1 == datetime(2026, 11, 30, 4, 30, 0, tzinfo=sh_tz)

    # Exactly 04:30 -> rolls over to tomorrow 04:30
    now_exact = datetime(2026, 11, 30, 4, 30, 0, tzinfo=sh_tz)
    nxt2 = compute_next_refresh_at("04:30", now=now_exact)
    assert nxt2 == datetime(2026, 12, 1, 4, 30, 0, tzinfo=sh_tz)

    # After 04:30 -> rolls over to tomorrow 04:30
    now_after = datetime(2026, 11, 30, 12, 26, 0, tzinfo=sh_tz)
    nxt3 = compute_next_refresh_at("04:30", now=now_after)
    assert nxt3 == datetime(2026, 12, 1, 4, 30, 0, tzinfo=sh_tz)

