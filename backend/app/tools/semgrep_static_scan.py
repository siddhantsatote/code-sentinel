from __future__ import annotations
import asyncio
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .base import Tool


class SemgrepStaticScan(Tool):
    @property
    def name(self) -> str:
        return "semgrep_static_scan"

    @property
    def description(self) -> str:
        return "Run semgrep with default security rules against a local repo checkout."

    @property
    def schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Path to the local repository checkout",
                },
            },
            "required": ["repo_path"],
        }

    async def run(self, target: str, **kwargs: Any) -> list[dict]:
        repo_path = kwargs.get("repo_path", "")
        path = Path(repo_path)

        if not repo_path or not path.exists():
            return [{
                "tool": self.name,
                "title": "Repository path not found",
                "severity": "info",
                "description": f"The specified path does not exist: {repo_path}",
                "location": repo_path,
                "recommendation": "Ensure the repository is cloned to the specified path.",
                "raw": "",
            }]

        semgrep_path = shutil.which("semgrep")
        if not semgrep_path:
            venv_scripts = Path(__file__).resolve().parent.parent.parent / ".venv" / "Scripts" / "semgrep.exe"
            if venv_scripts.exists():
                semgrep_path = str(venv_scripts)

        if not semgrep_path:
            return [{
                "tool": self.name,
                "title": "Semgrep not installed",
                "severity": "info",
                "description": "semgrep is not installed. Install with: pip install semgrep",
                "location": "",
                "recommendation": "Install semgrep: pip install semgrep",
                "raw": "",
            }]

        try:
            result = await asyncio.to_thread(
                subprocess.run,
                [semgrep_path, "scan", "--config", "auto", "--json", "--quiet", str(path)],
                capture_output=True, text=True, timeout=300,
            )
        except FileNotFoundError:
            return [{
                "tool": self.name,
                "title": "Semgrep not installed",
                "severity": "info",
                "description": "semgrep is not installed. Install with: pip install semgrep",
                "location": "",
                "recommendation": "Install semgrep: pip install semgrep",
                "raw": "",
            }]
        except subprocess.TimeoutExpired:
            return [{
                "tool": self.name,
                "title": "Semgrep scan timed out",
                "severity": "info",
                "description": "The semgrep scan exceeded the 300-second timeout.",
                "location": repo_path,
                "recommendation": "Run semgrep manually with a narrower scope.",
                "raw": "",
            }]
        except Exception as e:
            return [{
                "tool": self.name,
                "title": "Semgrep execution error",
                "severity": "info",
                "description": f"Error running semgrep: {e}",
                "location": "",
                "recommendation": "Check semgrep installation and permissions.",
                "raw": str(e),
            }]

        findings = []
        try:
            data = json.loads(result.stdout)
            if result.returncode not in (0, 1):
                errors = "; ".join(str(e.get("message", "")) for e in data.get("errors", []))
                return [{
                    "tool": self.name,
                    "title": "Static scan failed",
                    "severity": "info",
                    "description": f"semgrep exited {result.returncode}: {(errors or result.stderr)[-300:]}",
                    "location": "",
                    "recommendation": "This code was NOT statically analysed.",
                    "raw": "",
                }]
            for r in data.get("results", []):
                severity = self._map_severity(r.get("extra", {}).get("severity", "INFO"))
                findings.append({
                    "tool": self.name,
                    "title": r.get("check_id", "unknown"),
                    "severity": severity,
                    "description": r.get("extra", {}).get("message", "No message"),
                    "location": f"{r.get('path', 'unknown')}:{r.get('start', {}).get('line', '?')}",
                    "recommendation": r.get("extra", {}).get("fix", "Review and fix the identified issue."),
                    "raw": json.dumps(r),
                })
        except (json.JSONDecodeError, KeyError) as e:
            return [{
                "tool": self.name,
                "title": "Semgrep output parse error",
                "severity": "info",
                "description": f"semgrep exited {result.returncode} without readable output, so nothing was analysed: {result.stderr[-300:]}",
                "location": "",
                "recommendation": "Run semgrep manually to verify output format.",
                "raw": str(e),
            }]

        if not findings:
            findings.append({
                "tool": self.name,
                "title": "No static analysis findings",
                "severity": "info",
                "description": "Semgrep scan completed with no security findings.",
                "location": repo_path,
                "recommendation": "Continue monitoring. Consider custom rules for your tech stack.",
                "raw": "",
            })

        return findings

    def _map_severity(self, sev: str) -> str:
        sev = sev.upper()
        if sev == "ERROR":
            return "critical"
        if sev == "WARNING":
            return "high"
        if sev in ("INFO", "INVENTORY"):
            return "info"
        return "medium"
