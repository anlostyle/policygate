"""Policy editing, domain route simulation, Quick Add, and ruleset probing routes."""
from __future__ import annotations

import asyncio
from typing import Any

import httpx
import yaml
from fastapi import APIRouter, HTTPException, Request

from ..compiler import (
    B7,
    META,
    SURGE_AI_CATEGORIES,
    SURGE_CATEGORY_MAP,
    analyze_conflicts,
    compile_policy,
    has_surge_source,
    quick_add_rule,
    test_domain,
)
from ..models import PolicyUpdateRequest, ProbeRulesetRequest, QuickAddRequest, TestDomainRequest

router = APIRouter(prefix="/api/policy", tags=["policy"])


def _build_policy_response(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    raw_yaml = store.read_draft_yaml()
    policy = store.read_draft_policy()
    compiled = compile_policy(policy)
    conflicts = analyze_conflicts(policy)

    # Enrich routes with per-rule surge coverage metadata for UI
    route_meta = []
    for idx, r in enumerate(policy.get("routes") or []):
        ok_s, reason_s = has_surge_source(r) if isinstance(r, dict) else (False, "invalid")
        route_meta.append({"index": idx, "surge_ok": ok_s, "surge_source": reason_s})

    return {
        "policy": policy,
        "raw_yaml": raw_yaml,
        "dirty": store.is_draft_dirty(),
        "has_live": store.has_live(),
        "compile": {
            "ok": compiled.ok,
            "errors": compiled.errors,
            "warnings": compiled.warnings,
            "stats": compiled.stats,
        },
        "conflicts": conflicts,
        "route_meta": route_meta,
    }


@router.get("")
def get_policy(request: Request) -> dict[str, Any]:
    return _build_policy_response(request)


@router.put("")
def update_policy(payload: PolicyUpdateRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    if payload.raw_yaml is not None:
        try:
            store.write_draft_yaml(payload.raw_yaml)
        except (yaml.YAMLError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"YAML 解析失败: {exc}") from exc
    elif payload.policy is not None:
        try:
            store.write_draft_policy(payload.policy)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"策略写入失败: {exc}") from exc
    else:
        raise HTTPException(status_code=400, detail="请提供 policy 或 raw_yaml")
    return _build_policy_response(request)


@router.post("/test-domain")
def api_test_domain(payload: TestDomainRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    ruleset_index = getattr(request.app.state, "ruleset_index", None)
    policy = store.read_draft_policy()
    nodes = store.load_all_node_records()
    try:
        return test_domain(policy, payload.query, nodes, ruleset_index=ruleset_index)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/quick-add")
def api_quick_add(payload: QuickAddRequest, request: Request) -> dict[str, Any]:
    store = request.app.state.store
    policy = store.read_draft_policy()
    try:
        updated, summary = quick_add_rule(policy, payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.write_draft_policy(updated)
    resp = _build_policy_response(request)
    resp["quick_add"] = summary
    return resp


@router.post("/probe-ruleset")
async def api_probe_ruleset(payload: ProbeRulesetRequest) -> dict[str, Any]:
    """Async HTTP HEAD probe of MetaCubeX .srs/.yaml + blackmatrix7 .list availability."""
    kind = payload.kind
    cat = payload.category.strip()
    path_kind = {"geosite": "geo/geosite", "geoip": "geo/geoip", "geoip-lite": "geo-lite/geoip"}[kind]

    targets: dict[str, list[str]] = {
        "singbox": [f"{META}/sing/{path_kind}/{cat}.srs"],
        "clash": [f"{META}/meta/{path_kind}/{cat}.yaml"],
        "surge": [],
    }

    if payload.surge_list:
        names = [payload.surge_list] if isinstance(payload.surge_list, str) else list(payload.surge_list)
        targets["surge"] = [f"{B7}/{n}/{n}.list" for n in names if n]
    elif cat == "category-ai-!cn":
        targets["surge"] = [f"{B7}/{n}/{n}.list" for n in SURGE_AI_CATEGORIES]
    else:
        mapped = SURGE_CATEGORY_MAP.get(cat)
        if mapped:
            targets["surge"] = [f"{B7}/{mapped}/{mapped}.list"]
        else:
            # Also try capitalized candidate name on blackmatrix7 for helpful discovery
            guess = cat[:1].upper() + cat[1:]
            targets["surge"] = [f"{B7}/{guess}/{guess}.list"]

    async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
        async def _head(url: str) -> dict[str, Any]:
            try:
                r = await client.head(url)
                return {"url": url, "ok": r.status_code == 200, "status": r.status_code}
            except Exception as exc:
                return {"url": url, "ok": False, "status": 0, "error": str(exc)}

        results: dict[str, Any] = {}
        for platform, urls in targets.items():
            checks = list(await asyncio.gather(*(_head(u) for u in urls))) if urls else []
            results[platform] = {
                "ok": bool(checks) and all(c["ok"] for c in checks),
                "checks": checks,
            }

    suggested_surge_list = None
    if not SURGE_CATEGORY_MAP.get(cat) and not payload.surge_list and results["surge"]["ok"]:
        suggested_surge_list = cat[:1].upper() + cat[1:]

    return {
        "kind": kind,
        "category": cat,
        "results": results,
        "suggested_surge_list": suggested_surge_list,
    }


@router.post("/reset-draft")
def api_reset_draft(request: Request) -> dict[str, Any]:
    store = request.app.state.store
    ok = store.reset_draft_to_live()
    if not ok:
        raise HTTPException(status_code=400, detail="尚无已发布版本，无法重置草稿")
    return _build_policy_response(request)
