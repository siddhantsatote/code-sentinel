from __future__ import annotations
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .base import Tool


class GitleaksSecretScan(Tool):
    @property
    def name(self) -> str:
        return "gitleaks_secret_scan"

    @property
    def description(self) -> str:
        return "Run gitleaks secret scan against a local repo checkout. Requires gitleaks CLI to be installed."

    @property
    def schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Path to the local git repository checkout",
                },
            },
            "required": ["repo_path"],
        }

    async def run(self, target: str, **kwargs: Any) -> list[dict]:
        repo_path = kwargs.get("repo_path", "")

        if not repo_path:
            repo_path = target

        path = Path(repo_path)
        if not path.exists():
            return [{
                "tool": self.name,
                "title": "Repository path not found",
                "severity": "info",
                "description": f"The specified path does not exist: {repo_path}",
                "location": repo_path,
                "recommendation": "Ensure the repository is cloned to the specified path.",
                "raw": "",
            }]

        gitleaks_path = shutil.which("gitleaks")
        if not gitleaks_path:
            winget_path = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "WinGet" / "Packages" / "Gitleaks.Gitleaks_Microsoft.Winget.Source_8wekyb3d8bbwe" / "gitleaks.exe"
            if winget_path.exists():
                gitleaks_path = str(winget_path)

        if not gitleaks_path:
            return [{
                "tool": self.name,
                "title": "Gitleaks not installed",
                "severity": "info",
                "description": "gitleaks CLI is not installed or not found in PATH. Install from https://github.com/gitleaks/gitleaks/releases",
                "location": "",
                "recommendation": "Install gitleaks and ensure it's in your PATH.",
                "raw": "",
            }]

        try:
            result = subprocess.run(
                [gitleaks_path, "detect", "--source", str(path), "--report-format", "json", "--no-git", "--no-banner"],
                capture_output=True, text=True, timeout=120,
            )
        except FileNotFoundError:
            return [{
                "tool": self.name,
                "title": "Gitleaks not installed",
                "severity": "info",
                "description": "gitleaks CLI is not installed or not found in PATH. Install from https://github.com/gitleaks/gitleaks/releases",
                "location": "",
                "recommendation": "Install gitleaks and ensure it's in your PATH.",
                "raw": "",
            }]
        except subprocess.TimeoutExpired:
            return [{
                "tool": self.name,
                "title": "Gitleaks scan timed out",
                "severity": "info",
                "description": "The gitleaks scan exceeded the 120-second timeout.",
                "location": repo_path,
                "recommendation": "Run gitleaks manually with a smaller scope.",
                "raw": "",
            }]
        except Exception as e:
            return [{
                "tool": self.name,
                "title": "Gitleaks execution error",
                "severity": "info",
                "description": f"Error running gitleaks: {e}",
                "location": "",
                "recommendation": "Check gitleaks installation and permissions.",
                "raw": str(e),
            }]

        findings = []
        if result.stdout:
            try:
                leaks = json.loads(result.stdout)
                if isinstance(leaks, dict):
                    leaks = [leaks]
                for leak in leaks:
                    severity = self._map_severity(leak.get("severity", ""))
                    findings.append({
                        "tool": self.name,
                        "title": f"Secret leaked: {leak.get('rule', 'unknown')}",
                        "severity": severity,
                        "description": f"Secret detected: {leak.get('description', 'No description')}. Entropy: {leak.get('entropy', 'N/A')}",
                        "location": f"{leak.get('file', 'unknown')}:{leak.get('startLine', '?')}",
                        "recommendation": "Rotate the exposed secret immediately and remove it from version history.",
                        "raw": json.dumps(leak),
                    })
            except json.JSONDecodeError:
                pass

        if not findings:
            findings.append({
                "tool": self.name,
                "title": "No secrets detected by gitleaks",
                "severity": "info",
                "description": "Gitleaks scan completed with no findings.",
                "location": repo_path,
                "recommendation": "Continue monitoring. Consider regular automated scans.",
                "raw": "",
            })

        return findings

    def _map_severity(self, sev: str) -> str:
        sev = sev.lower()
        if sev in ("critical", "high"):
            return "critical"
        if sev == "medium":
            return "high"
        if sev == "low":
            return "medium"
        return "high"
