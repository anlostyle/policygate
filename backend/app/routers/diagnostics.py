"""One-Click Chain Diagnostics API routes (`/api/diagnostics/*`)."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from ..diagnostics import run_chain_diagnostics

router = APIRouter(prefix="/api/diagnostics", tags=["diagnostics"])


@router.post("/run")
async def post_run_diagnostics(request: Request) -> dict[str, Any]:
    return await run_chain_diagnostics(
        settings=request.app.state.settings,
        store=request.app.state.store,
        gateway_driver=request.app.state.gateway_driver,
        agh_client=request.app.state.agh_client,
        device_registry=request.app.state.device_registry,
        runtime_settings=getattr(request.app.state, "runtime_settings", None),
    )
