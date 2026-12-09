"""Policy compiler, rule conflict analyzer, domain route simulator, and Quick Add helper."""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .node_parser import client_compat

SPECIAL = {"🐸 手动选择", "♻️ 自动选择"}
DIRECT = "🎯 全球直连"
REJECT = "REJECT"
META = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat"
B7 = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Surge"

# Must match generator.js SURGE_CATEGORY_MAP
SURGE_CATEGORY_MAP: dict[str, str | None] = {
    "youtube": "YouTube",
    "google": "Google",
    "google-gemini": None,
    "github": "GitHub",
    "onedrive": "OneDrive",
    "microsoft": "Microsoft",
    "apple": "Apple",
    "telegram": "Telegram",
    "tiktok": "TikTok",
    "netflix": "Netflix",
    "paypal": "PayPal",
    "steam": "Steam",
    "steam@cn": "SteamCN",
    "cn": "China",
    "geolocation-!cn": "Proxy",
    "category-ai-!cn": None,
}

SURGE_AI_CATEGORIES = ["OpenAI", "Claude", "Gemini", "Copilot"]

# Known precedence pairs: (more_specific, broader) -> explanation
KNOWN_PRECEDENCE_PAIRS: list[tuple[str, str, str]] = [
    ("google-gemini", "google", "google-gemini 必须排在 google 之前，否则 Gemini 流量会被 google 提前截走"),
    ("category-ai-!cn", "google", "category-ai-!cn 建议排在 google 之前，避免 AI 服务被 google 提前截走"),
    ("youtube", "google", "youtube 必须排在 google 之前，否则 YouTube 流量会被 google 提前截走"),
    ("github", "microsoft", "github 必须排在 microsoft 之前，否则 GitHub 流量可能被 microsoft 提前截走"),
    ("onedrive", "microsoft", "onedrive 建议排在 microsoft 之前"),
    ("category-game-platforms-download", "steam", "游戏平台下载规则必须排在 steam 之前，否则下载流量会被 steam 商店规则截走"),
    ("steam@cn", "steam", "steam@cn 必须排在 steam 之前，否则国内下载镜像会被 steam 规则截走"),
]

CATCH_ALL_GEOSITES = {"geolocation-!cn", "cn"}

# Built-in domain heuristics for popular geosite categories (for instant offline route simulation)
GEOSITE_DOMAIN_HINTS: dict[str, tuple[str, ...]] = {
    "binance": ("binance.com", "binance.me", "bnbstatic.com", "binance.us"),
    "okx": ("okx.com", "okex.com"),
    "paypal": ("paypal.com", "paypalobjects.com", "paypal.me"),
    "category-game-platforms-download": (
        "steamcontent.com", "steamserver.net", "steampipe.akamaized.net",
        "epicgames-download1.akamaized.net", "blzddist1-a.akamaihd.net", "xboxlive.com",
    ),
    "steam@cn": ("steamchina.com", "dl.steam.clngaa.com", "xz.pphimalayanrt.com", "steamcontent.com"),
    "category-ai-!cn": (
        "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
        "claude.ai", "anthropic.com", "perplexity.ai", "poe.com", "grok.com", "x.ai",
        "cursor.sh", "cursor.com", "copilot.microsoft.com",
    ),
    "google-gemini": (
        "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
        "makersuite.google.com", "deepmind.google", "bard.google.com",
    ),
    "youtube": ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "yt.be"),
    "netflix": ("netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com", "fast.com"),
    "tiktok": ("tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly"),
    "google": (
        "google.com", "google.co.jp", "googleapis.com", "gstatic.com", "gmail.com",
        "googleusercontent.com", "g.co", "android.com", "chrome.com", "chromium.org",
    ),
    "github": ("github.com", "githubusercontent.com", "github.io", "githubassets.com", "ghcr.io"),
    "telegram": ("telegram.org", "t.me", "telegra.ph", "tdesktop.com", "telesco.pe"),
    "steam": ("steampowered.com", "steamcommunity.com", "steamstatic.com", "s.team"),
    "onedrive": ("onedrive.live.com", "1drv.ms", "1drv.com", "sharepoint.com"),
    "microsoft": (
        "microsoft.com", "windowsupdate.com", "windows.com", "live.com",
        "office.com", "office365.com", "msn.com", "bing.com", "azure.com", "visualstudio.com",
    ),
    "apple": ("apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "me.com"),
    "cn": (
        "cn", "baidu.com", "qq.com", "weixin.qq.com", "wechat.com", "taobao.com",
        "tmall.com", "jd.com", "bilibili.com", "zhihu.com", "163.com", "126.com",
        "aliyun.com", "aliyuncs.com", "douyin.com", "xiaohongshu.com", "weibo.com",
        "mi.com", "miui.com", "huawei.com", "meituan.com", "pinduoduo.com",
    ),
}


@dataclass
class CompileResult:
    rules_json: dict[str, Any]
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: list[tuple[str, str]] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def norm_target(t: str) -> str:
    return {"DIRECT": DIRECT, "REJECT": REJECT}.get(t, t)


def denorm_target(t: str) -> str:
    return {DIRECT: "DIRECT", REJECT: "REJECT"}.get(t, t)


def rule_identifier(rule: dict[str, Any], index: int = 0) -> str:
    return (
        rule.get("tag")
        or rule.get("geosite")
        or rule.get("geoip")
        or rule.get("geoip-lite")
        or f"routes[{index}]"
    )


def rule_kind(rule: dict[str, Any]) -> str:
    if "custom" in rule:
        return "custom"
    if any(k in rule for k in ("domain", "domain_suffix", "domain_keyword")):
        return "inline"
    for k in ("geosite", "geoip", "geoip-lite"):
        if k in rule:
            return k
    return "unknown"


def has_surge_source(rule: dict[str, Any]) -> tuple[bool, str]:
    kind = rule_kind(rule)
    if kind == "inline":
        return True, "inline"
    if kind == "custom":
        urls = (rule.get("custom") or {}).get("urls") or {}
        if urls.get("surge") or urls.get("clash"):
            return True, "custom"
        return False, "custom 缺少 surge/clash URL"
    surge = rule.get("surge")
    if isinstance(surge, dict):
        if surge.get("list"):
            return True, f"surge.list:{surge['list']}"
        if any(surge.get(k) for k in ("domain", "domain_suffix", "domain_keyword")):
            return True, "surge.inline"
    if kind in {"geosite", "geoip", "geoip-lite"}:
        cat = rule.get(kind, "")
        if cat == "category-ai-!cn":
            return True, "surge-ai-multi"
        mapped = SURGE_CATEGORY_MAP.get(cat)
        if mapped:
            return True, f"blackmatrix7:{mapped}"
        return False, f"Surge 无默认映射（需配置 surge.list 或 surge.domain_suffix）"
    return False, "未知规则类型"


def compile_policy(policy: dict[str, Any]) -> CompileResult:
    """Compile policy.yaml dict -> rules.json dict."""
    errors: list[str] = []
    warnings: list[str] = []
    checks: list[tuple[str, str]] = []

    if not isinstance(policy, dict):
        return CompileResult(rules_json={}, errors=["policy 顶层必须是 YAML 映射对象"])

    regions = policy.get("regions")
    if not isinstance(regions, dict) or not isinstance(regions.get("list"), list):
        errors.append("缺少 regions.list 配置")
        regions = {"list": []}

    scenes = policy.get("scenes")
    if not isinstance(scenes, list):
        errors.append("缺少 scenes 列表")
        scenes = []

    routes = policy.get("routes")
    if not isinstance(routes, list):
        errors.append("缺少 routes 列表")
        routes = []

    region_names = [r["name"] for r in regions["list"] if isinstance(r, dict) and r.get("name")]
    scene_names = [s["name"] for s in scenes if isinstance(s, dict) and s.get("name")]
    known = set(region_names) | set(scene_names) | SPECIAL | {DIRECT, REJECT}

    all_names = scene_names + region_names
    for dup in sorted({n for n in all_names if all_names.count(n) > 1}):
        errors.append(f"重名：{dup}")

    out_regions = [
        {
            "id": r["name"],
            "type": "fallback",
            "filter": r["filter"],
            **({"prefer": r["prefer"]} if r.get("prefer") else {}),
            "interval": regions.get("probe_interval", "60s"),
        }
        for r in regions["list"]
        if isinstance(r, dict) and r.get("name")
    ]
    out_regions += [
        {"id": "🐸 手动选择", "type": "selector", "filter": ".*"},
        {
            "id": "♻️ 自动选择",
            "type": "urltest",
            "filter": ".*",
            "interval": regions.get("auto_interval", "10m"),
            "tolerance": regions.get("auto_tolerance", 100),
        },
    ]

    groups = []
    for s in scenes:
        if not isinstance(s, dict) or not s.get("name"):
            errors.append(f"非法场景定义：{s}")
            continue
        opts = [norm_target(o) for o in s.get("options", [])]
        if not opts:
            errors.append(f"场景 {s['name']} 的 options 不能为空")
        for o in opts:
            if o not in known:
                errors.append(f"场景 {s['name']} 的选项 {o} 不存在")
            if o == s["name"]:
                errors.append(f"场景 {s['name']} 引用了自己")
        groups.append({"id": s["name"], "type": "selector", "children": opts})

    rules: list[dict[str, Any]] = []
    used_scenes: set[str] = set()
    for i, r in enumerate(routes):
        if not isinstance(r, dict):
            errors.append(f"routes[{i}] 格式无效")
            continue
        to = norm_target(r.get("to", ""))
        where = rule_identifier(r, i)
        if to not in known:
            errors.append(f"路由 {where} 的目标 {to} 不存在")
        if to in scene_names:
            used_scenes.add(to)

        rule: dict[str, Any] = {"outbound": to}
        if "custom" in r:
            if "tag" not in r:
                errors.append(f"routes[{i}] custom 规则缺少 tag")
            rule.update({"type": "custom", "tag": r.get("tag", f"custom-{i}"), **r["custom"]})
        elif any(k in r for k in ("domain", "domain_suffix", "domain_keyword")):
            if "tag" not in r:
                errors.append(f"routes[{i}] 内联规则缺少 tag")
            rule.update({"type": "inline", "tag": r.get("tag", f"inline-{i}")})
            for k in ("domain", "domain_suffix", "domain_keyword"):
                if k in r and r[k] is not None:
                    rule[k] = list(r[k])
        else:
            for k in ("geosite", "geoip", "geoip-lite"):
                if k in r:
                    rule.update({"type": k, "category": r[k]})
                    kind = {"geosite": "geo/geosite", "geoip": "geo/geoip", "geoip-lite": "geo-lite/geoip"}[k]
                    checks.append((f"{k}:{r[k]} sing-box", f"{META}/sing/{kind}/{r[k]}.srs"))
                    checks.append((f"{k}:{r[k]} clash", f"{META}/meta/{kind}/{r[k]}.yaml"))
                    break
            else:
                errors.append(f"routes[{i}] 无法识别：{r}")

        if "surge" in r and r["surge"] is not None:
            rule["surge"] = r["surge"]
            s_list = r["surge"].get("list") if isinstance(r["surge"], dict) else None
            names = [s_list] if isinstance(s_list, str) else (list(s_list) if isinstance(s_list, list) else [])
            for name in names:
                checks.append((f"surge list {name}", f"{B7}/{name}/{name}.list"))
        rules.append(rule)

    final_raw = policy.get("final", "")
    final = norm_target(final_raw)
    if final not in known:
        errors.append(f"final {final} 不存在")
    used_scenes.add(final)

    for s in scene_names:
        referenced = s in used_scenes or any(s in g["children"] for g in groups)
        if not referenced:
            warnings.append(f"场景 {s} 没有被任何规则或场景引用")

    region_id_set = {x["id"] for x in out_regions}
    constraints = sum(1 for r in rules if r["outbound"] in region_id_set)

    rules_json = {
        "settings": policy.get("settings", {}),
        "dns": policy.get("dns", {}),
        "regions": out_regions,
        "groups": groups,
        "rules": rules,
        "final": final,
    }
    return CompileResult(
        rules_json=rules_json,
        errors=errors,
        warnings=warnings,
        checks=checks,
        stats={
            "regions": len(region_names),
            "scenes": len(groups),
            "rules": len(rules),
            "constraints": constraints,
        },
    )


def _domain_covered_by(earlier_type: str, earlier_val: str, later_type: str, later_val: str) -> bool:
    e = earlier_val.lower().strip(".")
    l = later_val.lower().strip(".")
    if not e or not l:
        return False
    if earlier_type == "domain":
        return later_type == "domain" and e == l
    if earlier_type == "domain_suffix":
        if later_type in {"domain", "domain_suffix"}:
            return l == e or l.endswith("." + e)
    if earlier_type == "domain_keyword":
        return e in l
    return False


def analyze_conflicts(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """Analyze ordered routes for shadow conflicts, duplicates, precedence issues, and missing Surge sources."""
    routes = policy.get("routes") or []
    findings: list[dict[str, Any]] = []

    seen_tags: dict[str, int] = {}
    seen_geosites: dict[str, int] = {}
    seen_geoips: dict[tuple[str, str], int] = {}
    seen_inline_matchers: list[tuple[int, str, str, str, str]] = []  # (idx, tag, mtype, val, to)
    catch_all_seen: list[tuple[int, str]] = []

    for i, r in enumerate(routes):
        if not isinstance(r, dict):
            continue
        ident = rule_identifier(r, i)
        kind = rule_kind(r)
        to = r.get("to", "")

        # 1. Duplicate tag
        if r.get("tag"):
            t = r["tag"]
            if t in seen_tags:
                findings.append({
                    "rule_index": i,
                    "related_index": seen_tags[t],
                    "severity": "error",
                    "code": "duplicate_tag",
                    "message": f"标签 {t} 与第 {seen_tags[t] + 1} 条规则重复",
                })
            else:
                seen_tags[t] = i

        # 2. Surge coverage check
        ok_surge, surge_reason = has_surge_source(r)
        if not ok_surge:
            findings.append({
                "rule_index": i,
                "related_index": None,
                "severity": "error",
                "code": "missing_surge_source",
                "message": f"{ident}: {surge_reason}",
            })

        # 3. Geosite / GeoIP duplicate & precedence checks
        if kind == "geosite":
            cat = r["geosite"]
            if cat in seen_geosites:
                findings.append({
                    "rule_index": i,
                    "related_index": seen_geosites[cat],
                    "severity": "warning",
                    "code": "duplicate_geosite",
                    "message": f"geosite:{cat} 已被第 {seen_geosites[cat] + 1} 条规则命中，本条不会生效",
                })
            else:
                seen_geosites[cat] = i

            # Check known specific-after-broader precedence
            for spec, broad, msg in KNOWN_PRECEDENCE_PAIRS:
                if cat == spec and broad in seen_geosites:
                    findings.append({
                        "rule_index": i,
                        "related_index": seen_geosites[broad],
                        "severity": "warning",
                        "code": "shadowed_geosite",
                        "message": f"{msg}（当前排在第 {seen_geosites[broad] + 1} 条 geosite:{broad} 之后）",
                    })

            # Check specific geosite after catch-all geolocation-!cn / cn
            if cat in CATCH_ALL_GEOSITES:
                catch_all_seen.append((i, cat))
            elif catch_all_seen:
                ca_idx, ca_cat = catch_all_seen[0]
                findings.append({
                    "rule_index": i,
                    "related_index": ca_idx,
                    "severity": "warning",
                    "code": "after_catch_all",
                    "message": f"geosite:{cat} 排在兜底规则 geosite:{ca_cat}（第 {ca_idx + 1} 条）之后，可能被提前截走",
                })

        elif kind in {"geoip", "geoip-lite"}:
            key = (kind, r[kind])
            if key in seen_geoips:
                findings.append({
                    "rule_index": i,
                    "related_index": seen_geoips[key],
                    "severity": "warning",
                    "code": "duplicate_geoip",
                    "message": f"{kind}:{r[kind]} 与第 {seen_geoips[key] + 1} 条规则重复",
                })
            else:
                seen_geoips[key] = i

        # 4. Inline domain shadowing check
        elif kind == "inline":
            if catch_all_seen:
                ca_idx, ca_cat = catch_all_seen[0]
                findings.append({
                    "rule_index": i,
                    "related_index": ca_idx,
                    "severity": "warning",
                    "code": "inline_after_catch_all",
                    "message": f"自定义规则 {ident} 排在 geosite:{ca_cat}（第 {ca_idx + 1} 条）之后，可能被提前截走",
                })
            for mtype in ("domain", "domain_suffix", "domain_keyword"):
                for val in r.get(mtype) or []:
                    for prev_i, prev_tag, prev_type, prev_val, prev_to in seen_inline_matchers:
                        if _domain_covered_by(prev_type, prev_val, mtype, val):
                            findings.append({
                                "rule_index": i,
                                "related_index": prev_i,
                                "severity": "warning",
                                "code": "shadowed_inline",
                                "message": (
                                    f"规则 {ident} 中的 {mtype}:{val} 已被第 {prev_i + 1} 条 "
                                    f"{prev_tag} ({prev_type}:{prev_val} → {prev_to}) 覆盖"
                                ),
                            })
                    seen_inline_matchers.append((i, ident, mtype, str(val), to))

    return findings


def normalize_domain_input(raw: str) -> str:
    """Extract lowercase hostname from a URL, host:port, or bare domain."""
    s = raw.strip()
    if not s:
        return ""
    if "://" in s:
        parsed = urlparse(s)
        host = parsed.hostname or ""
    else:
        # Handle path or port without scheme
        s_clean = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if s_clean.startswith("["):
            host = s_clean.split("]", 1)[0].lstrip("[")
        elif ":" in s_clean:
            host = s_clean.rsplit(":", 1)[0]
        else:
            host = s_clean
    return host.strip().lower().rstrip(".")


def match_nodes_for_region(region: dict[str, Any], nodes: list[dict[str, Any]], client: str = "singbox") -> list[dict[str, Any]]:
    """Return enabled nodes matching region filter, ordered by region.prefer, filtered by client compatibility."""
    pattern = region.get("filter") or ".*"
    try:
        rx = re.compile(pattern)
    except re.error:
        rx = re.compile(".*")

    matched: list[dict[str, Any]] = []
    for n in nodes:
        if not n.get("enabled", True):
            continue
        ob = n.get("outbound") or n
        compat = client_compat(ob)
        if client == "surge" and not compat["surge"]:
            continue
        if client == "clash" and not compat["clash"]:
            continue
        if client == "singbox" and not compat["singbox"]:
            continue
        tag = ob.get("tag", "")
        if rx.search(tag):
            matched.append(ob)

    prefer = region.get("prefer")
    if prefer:
        try:
            pref_rx = re.compile(prefer)
            head = [m for m in matched if pref_rx.search(m.get("tag", ""))]
            tail = [m for m in matched if not pref_rx.search(m.get("tag", ""))]
            matched = head + tail
        except re.error:
            pass
    return matched


def _resolve_target_for_client(
    policy: dict[str, Any],
    target: str,
    nodes: list[dict[str, Any]],
    client: str,
    depth: int = 0,
) -> dict[str, Any]:
    norm = norm_target(target)
    if depth > 6:
        return {"exit": "循环引用", "chain": [norm], "status": "error", "note": "场景存在循环引用"}
    if norm == DIRECT:
        return {"exit": DIRECT, "chain": [DIRECT], "status": "ok", "note": ""}
    if norm == REJECT:
        return {"exit": REJECT, "chain": [REJECT], "status": "ok", "note": ""}

    # Scene?
    scenes = {s["name"]: s for s in (policy.get("scenes") or []) if isinstance(s, dict) and s.get("name")}
    if norm in scenes:
        opts = [norm_target(o) for o in scenes[norm].get("options") or []]
        # Skip regions with no compatible nodes on this client (matching generator.js)
        regions_map = {r["name"]: r for r in ((policy.get("regions") or {}).get("list") or [])}
        active_opts = []
        for o in opts:
            if o in regions_map:
                if match_nodes_for_region(regions_map[o], nodes, client):
                    active_opts.append(o)
            else:
                active_opts.append(o)
        if not active_opts:
            return {"exit": "无可用出口", "chain": [norm], "status": "error", "note": f"{client} 下无可用选项"}
        sub = _resolve_target_for_client(policy, active_opts[0], nodes, client, depth + 1)
        return {
            "exit": sub["exit"],
            "chain": [norm] + sub["chain"],
            "status": sub["status"],
            "note": sub["note"],
        }

    # Region?
    regions_map = {r["name"]: r for r in ((policy.get("regions") or {}).get("list") or [])}
    if norm in regions_map:
        members = match_nodes_for_region(regions_map[norm], nodes, client)
        if not members:
            return {
                "exit": "规则跳过（无可用节点）" if client == "surge" else "无可用节点",
                "chain": [norm],
                "status": "warn",
                "note": f"{client} 下 {norm} 没有兼容节点",
            }
        return {
            "exit": members[0]["tag"],
            "chain": [norm, members[0]["tag"]],
            "status": "ok",
            "note": f"备用: {', '.join(m['tag'] for m in members[1:])}" if len(members) > 1 else "",
        }

    # Special groups
    if norm in SPECIAL:
        enabled = [
            (n.get("outbound") or n)
            for n in nodes
            if n.get("enabled", True) and client_compat(n.get("outbound") or n).get(client, True)
        ]
        first = enabled[0]["tag"] if enabled else "DIRECT"
        return {"exit": first, "chain": [norm, first], "status": "ok", "note": ""}

    return {"exit": norm, "chain": [norm], "status": "ok", "note": ""}


def _domain_matches_suffix(host: str, suffix: str) -> bool:
    s = suffix.lower().strip(".")
    return host == s or host.endswith("." + s)


def test_domain(
    policy: dict[str, Any],
    raw_query: str,
    nodes: list[dict[str, Any]] | None = None,
    ruleset_index: Any | None = None,
) -> dict[str, Any]:
    """Simulate how a domain/URL routes through policy.yaml.
    Uses real geosite.dat index when ruleset_index is ready; falls back to heuristics otherwise.
    """
    host = normalize_domain_input(raw_query)
    if not host:
        raise ValueError("请输入有效的域名或 URL")
    node_list = nodes or []
    routes = policy.get("routes") or []
    index_ready = bool(ruleset_index is not None and getattr(ruleset_index, "is_geosite_ready", False))

    matched_rule: dict[str, Any] | None = None
    match_confidence = "final"
    match_detail = ""
    fallback_catch_all: tuple[int, dict[str, Any], str] | None = None

    for idx, r in enumerate(routes):
        if not isinstance(r, dict):
            continue
        kind = rule_kind(r)
        if kind == "inline":
            for d in r.get("domain") or []:
                if host == str(d).lower().strip("."):
                    matched_rule = {"index": idx, "rule": r, "ident": rule_identifier(r, idx), "kind": kind}
                    match_confidence = "exact"
                    match_detail = f"精确域名 domain:{d}"
                    break
            if matched_rule:
                break
            for s in r.get("domain_suffix") or []:
                if _domain_matches_suffix(host, str(s)):
                    matched_rule = {"index": idx, "rule": r, "ident": rule_identifier(r, idx), "kind": kind}
                    match_confidence = "exact"
                    match_detail = f"域名后缀 domain_suffix:{s}"
                    break
            if matched_rule:
                break
            for kw in r.get("domain_keyword") or []:
                if str(kw).lower() in host:
                    matched_rule = {"index": idx, "rule": r, "ident": rule_identifier(r, idx), "kind": kind}
                    match_confidence = "exact"
                    match_detail = f"域名关键词 domain_keyword:{kw}"
                    break
            if matched_rule:
                break
        elif kind == "geosite":
            cat = r["geosite"]
            if index_ready and ruleset_index.has_category(cat):
                ok_cat, detail_cat = ruleset_index.match_category(cat, host)
                if ok_cat:
                    matched_rule = {"index": idx, "rule": r, "ident": f"geosite:{cat}", "kind": kind}
                    match_confidence = "geosite_exact"
                    match_detail = f"geosite:{cat}（geosite.dat 实测命中 {detail_cat}）"
                    break
                continue
            # Heuristic fallback when geosite.dat is unavailable or category missing
            if cat == "geolocation-!cn":
                if not host.endswith(".cn") and fallback_catch_all is None:
                    fallback_catch_all = (idx, r, "内置启发式匹配（非 .cn 域名通常命中 geosite:geolocation-!cn）")
                continue
            hints = GEOSITE_DOMAIN_HINTS.get(cat, ())
            for h in hints:
                if _domain_matches_suffix(host, h):
                    matched_rule = {"index": idx, "rule": r, "ident": f"geosite:{cat}", "kind": kind}
                    match_confidence = "geosite_known"
                    match_detail = f"geosite:{cat}（启发式特征后缀 {h}）"
                    break
            if matched_rule:
                break

    if not matched_rule and fallback_catch_all is not None:
        idx, r, detail = fallback_catch_all
        matched_rule = {"index": idx, "rule": r, "ident": f"geosite:{r['geosite']}", "kind": "geosite"}
        match_confidence = "geosite_heuristic"
        match_detail = detail

    if matched_rule:
        target = matched_rule["rule"].get("to", policy.get("final", ""))
        is_final = False
    else:
        target = policy.get("final", "🐠 漏网之鱼")
        is_final = True
        match_detail = f"未命中具体规则，落入兜底 {target}"

    per_client = {
        client: _resolve_target_for_client(policy, target, node_list, client)
        for client in ("singbox", "clash", "surge")
    }

    inline_groups = [
        {
            "tag": r["tag"],
            "to": r.get("to", ""),
            "why": r.get("why", ""),
            "count": len(r.get("domain_suffix") or []) + len(r.get("domain") or []) + len(r.get("domain_keyword") or []),
        }
        for r in routes
        if isinstance(r, dict) and rule_kind(r) == "inline" and r.get("tag")
    ]

    matching_rulesets = (
        ruleset_index.lookup_domain(host, policy=policy)
        if index_ready
        else {"specific": [], "broad": []}
    )

    return {
        "query": raw_query,
        "domain": host,
        "index_backed": index_ready,
        "is_final_fallback": is_final,
        "match_confidence": match_confidence,
        "match_detail": match_detail,
        "matched_rule": (
            {
                "index": matched_rule["index"],
                "ident": matched_rule["ident"],
                "kind": matched_rule["kind"],
                "to": matched_rule["rule"].get("to", ""),
                "why": matched_rule["rule"].get("why", ""),
            }
            if matched_rule
            else None
        ),
        "target": target,
        "chain": per_client["singbox"]["chain"],
        "default_exit": per_client["singbox"]["exit"],
        "per_client": per_client,
        "available_inline_groups": inline_groups,
        "matching_rulesets": matching_rulesets,
    }


test_domain.__test__ = False  # type: ignore[attr-defined]


def quick_add_rule(policy: dict[str, Any], req: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Mutate a deep copy of policy with a Quick Add action.
    Returns (updated_policy, summary_dict).
    """
    updated = copy.deepcopy(policy)
    routes: list[dict[str, Any]] = updated.setdefault("routes", [])
    mode = req["mode"]

    raw_domains: list[str] = []
    if req.get("domains"):
        raw_domains.extend(req["domains"])
    if req.get("domain"):
        raw_domains.extend(re.split(r"[\s,]+", req["domain"]))
    cleaned_domains = []
    for d in raw_domains:
        nd = normalize_domain_input(d)
        if nd and nd not in cleaned_domains:
            cleaned_domains.append(nd)

    match_type = req.get("match_type") or "domain_suffix"
    if match_type not in {"domain_suffix", "domain", "domain_keyword"}:
        raise ValueError(f"Unsupported match_type: {match_type}")

    if mode == "merge_group":
        group_tag = (req.get("group_tag") or "").strip()
        if not group_tag:
            raise ValueError("merge_group 模式必须指定 group_tag")
        if not cleaned_domains:
            raise ValueError("请提供至少一个域名")
        for idx, r in enumerate(routes):
            if isinstance(r, dict) and r.get("tag") == group_tag:
                existing = list(r.get(match_type) or [])
                added = []
                for d in cleaned_domains:
                    if d not in existing:
                        existing.append(d)
                        added.append(d)
                r[match_type] = existing
                return updated, {
                    "action": "merge_group",
                    "group_tag": group_tag,
                    "rule_index": idx,
                    "added": added,
                    "skipped": [d for d in cleaned_domains if d not in added],
                }
        raise ValueError(f"未找到自定义规则组：{group_tag}")

    if mode == "new_inline":
        if not cleaned_domains:
            raise ValueError("请提供至少一个域名")
        to = (req.get("to") or "").strip()
        if not to:
            raise ValueError("必须指定目标出口 to")
        tag = (req.get("tag") or "").strip()
        if not tag:
            slug = re.sub(r"[^a-z0-9-]+", "-", cleaned_domains[0].lower()).strip("-")
            tag = f"user-{slug[:32]}"
        # Ensure unique tag
        existing_tags = {r.get("tag") for r in routes if isinstance(r, dict) and r.get("tag")}
        base_tag = tag
        suffix_num = 2
        while tag in existing_tags:
            tag = f"{base_tag}-{suffix_num}"
            suffix_num += 1

        new_rule: dict[str, Any] = {
            "tag": tag,
            match_type: cleaned_domains,
            "to": to,
        }
        if req.get("why"):
            new_rule["why"] = req["why"].strip()

        # Smart insert position: before first non-inline or specified insert_index
        insert_idx = req.get("insert_index")
        if insert_idx is None:
            # Place custom inline rules at top of constraints/custom section so they take precedence
            insert_idx = 0
            for idx, r in enumerate(routes):
                if isinstance(r, dict) and rule_kind(r) == "inline":
                    insert_idx = idx + 1
                else:
                    break
        insert_idx = max(0, min(len(routes), int(insert_idx)))
        routes.insert(insert_idx, new_rule)
        return updated, {
            "action": "new_inline",
            "tag": tag,
            "rule_index": insert_idx,
            "rule": new_rule,
        }

    if mode == "new_geosite":
        geosite = (req.get("geosite") or "").strip()
        geoip = (req.get("geoip") or "").strip()
        to = (req.get("to") or "").strip()
        if not (geosite or geoip):
            raise ValueError("必须指定 geosite 或 geoip 名称")
        if not to:
            raise ValueError("必须指定目标出口 to")

        new_rule = {"geosite": geosite} if geosite else {"geoip": geoip}
        new_rule["to"] = to
        if req.get("why"):
            new_rule["why"] = req["why"].strip()
        if req.get("surge_list"):
            new_rule["surge"] = {"list": req["surge_list"]}
        elif req.get("surge_domain_suffix"):
            new_rule["surge"] = {"domain_suffix": [normalize_domain_input(x) for x in req["surge_domain_suffix"] if normalize_domain_input(x)]}

        insert_idx = req.get("insert_index")
        if insert_idx is None:
            # Smart insert position:
            # 1) If known precedence requires placing before a broader geosite, insert right before it
            for spec, broad, _ in KNOWN_PRECEDENCE_PAIRS:
                if geosite == spec:
                    for idx, r in enumerate(routes):
                        if isinstance(r, dict) and r.get("geosite") == broad:
                            insert_idx = idx
                            break
            # 2) Otherwise insert before geolocation-!cn / cn catch-all
            if insert_idx is None:
                for idx, r in enumerate(routes):
                    if isinstance(r, dict) and r.get("geosite") in CATCH_ALL_GEOSITES:
                        insert_idx = idx
                        break
            if insert_idx is None:
                insert_idx = len(routes)
        insert_idx = max(0, min(len(routes), int(insert_idx)))
        routes.insert(insert_idx, new_rule)
        return updated, {
            "action": "new_geosite",
            "rule_index": insert_idx,
            "rule": new_rule,
        }

    raise ValueError(f"Unsupported quick-add mode: {mode}")
