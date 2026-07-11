from __future__ import annotations
import asyncio
import json
import os
import time
from typing import AsyncGenerator

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..agent import run_agent_scan
from ..storage.store import store
from ..tools.registry import ToolRegistry
from ..tools.authz_probe import AuthzProbe
from ..tools.gitleaks_secret_scan import GitleaksSecretScan
from ..tools.osv_dependency_scan import OSVDependencyScan
from ..tools.semgrep_static_scan import SemgrepStaticScan

router = APIRouter()

_registry = ToolRegistry()
_registry.register(OSVDependencyScan())
_registry.register(GitleaksSecretScan())
_registry.register(SemgrepStaticScan())
_registry.register(AuthzProbe())


class ScanRequest(BaseModel):
    repo_url: str = ""
    manifest_content: str = ""
    target_base_url: str = ""


class ScanResponse(BaseModel):
    scan_id: str


@router.post("/scan")
async def create_scan(body: ScanRequest) -> ScanResponse:
    target = body.repo_url or "cli-target"
    scan = store.create_scan(
        target=target,
        target_base_url=body.target_base_url,
        manifest_content=body.manifest_content,
    )

    api_key = os.environ.get("LLM_API_KEY", os.environ.get("GROQ_API_KEY", ""))

    asyncio.create_task(
        run_agent_scan(
            scan_id=scan.id,
            api_key=api_key,
            registry=_registry,
            target=target,
            manifest_content=body.manifest_content,
            target_base_url=body.target_base_url,
        )
    )

    return ScanResponse(scan_id=scan.id)


@router.get("/scan/{scan_id}")
async def get_scan(scan_id: str):
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "id": scan.id,
        "status": scan.status.value,
        "target": scan.target,
        "findings": scan.findings,
        "events": scan.events,
        "created_at": scan.created_at,
    }


@router.get("/scan/{scan_id}/stream")
async def stream_scan(scan_id: str):
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    async def event_generator() -> AsyncGenerator[str, None]:
        last_index = 0
        while True:
            events = store.get_events_since(scan_id, last_index)
            for event in events:
                last_index += 1
                yield f"data: {json.dumps(event)}\n\n"

            current = store.get_scan(scan_id)
            if current and current.status.value in ("completed", "failed"):
                break

            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
