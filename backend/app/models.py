from __future__ import annotations
import uuid
from enum import Enum
from dataclasses import dataclass, field
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    tool: str
    title: str
    severity: Severity
    description: str
    location: str = ""
    recommendation: str = ""
    raw: str = ""

    def to_dict(self) -> dict:
        return {
            "id": f"F-{uuid.uuid4().hex[:6].upper()}",
            "tool": self.tool,
            "title": self.title,
            "severity": self.severity.value,
            "description": self.description,
            "location": self.location,
            "recommendation": self.recommendation,
            "raw": self.raw,
            "timestamp": None,
        }


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class Scan:
    id: str
    status: ScanStatus = ScanStatus.PENDING
    target: str = ""
    target_base_url: str = ""
    manifest_content: str = ""
    findings: list[dict] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    created_at: float = 0.0
