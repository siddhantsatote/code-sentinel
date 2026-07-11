from __future__ import annotations
import time
import uuid
from typing import AsyncIterator

from ..models import Scan, ScanStatus


class ScanStore:
    def __init__(self) -> None:
        self._scans: dict[str, Scan] = {}
        self._events: dict[str, list[dict]] = {}

    def create_scan(self, target: str = "", target_base_url: str = "", manifest_content: str = "") -> Scan:
        scan_id = f"scan_{uuid.uuid4().hex[:12]}"
        scan = Scan(
            id=scan_id,
            status=ScanStatus.PENDING,
            target=target,
            target_base_url=target_base_url,
            manifest_content=manifest_content,
            created_at=time.time(),
        )
        self._scans[scan_id] = scan
        self._events[scan_id] = []
        return scan

    def get_scan(self, scan_id: str) -> Scan | None:
        return self._scans.get(scan_id)

    def update_scan(self, scan_id: str, **kwargs) -> Scan | None:
        scan = self._scans.get(scan_id)
        if scan is None:
            return None
        for k, v in kwargs.items():
            if hasattr(scan, k):
                if k == "status" and isinstance(v, str):
                    v = ScanStatus(v)
                setattr(scan, k, v)
        return scan

    def add_event(self, scan_id: str, event: dict) -> None:
        if scan_id in self._events:
            self._events[scan_id].append(event)
        scan = self._scans.get(scan_id)
        if scan is not None:
            scan.events.append(event)

    def add_finding(self, scan_id: str, finding: dict) -> None:
        scan = self._scans.get(scan_id)
        if scan is not None:
            scan.findings.append(finding)

    def get_events_since(self, scan_id: str, index: int = 0) -> list[dict]:
        events = self._events.get(scan_id, [])
        return events[index:]

    def event_count(self, scan_id: str) -> int:
        return len(self._events.get(scan_id, []))


store = ScanStore()
