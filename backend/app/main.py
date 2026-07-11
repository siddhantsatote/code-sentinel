from __future__ import annotations
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .routers.scan import router as scan_router

app = FastAPI(
    title="Codebreaker API",
    description="Autonomous security analysis agent API",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(scan_router, prefix="/api")


@app.get("/api/health")
async def health():
    return {"status": "ok"}
