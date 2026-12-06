from __future__ import annotations
import asyncio
import json
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from .base import Tool


class OSVDependencyScan(Tool):
    @property
    def name(self) -> str:
        return "osv_dependency_scan"

    @property
    def description(self) -> str:
        return "Parse a dependency manifest (requirements.txt, package.json) and query the OSV.dev API for known CVEs in pinned versions."

    @property
    def schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "manifest_content": {
                    "type": "string",
                    "description": "Raw content of a requirements.txt or package.json file",
                },
                "manifest_type": {
                    "type": "string",
                    "enum": ["requirements.txt", "package.json"],
                    "description": "Type of manifest file",
                },
            },
            "required": ["manifest_content", "manifest_type"],
        }

    def _parse_requirements_txt(self, content: str) -> list[dict]:
        pkgs = []
        for line in content.splitlines():
            line = line.split("#")[0].split(";")[0].strip()
            if not line or line.startswith("-"):
                continue
            m = re.match(r"([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*(.*)", line)
            if not m:
                continue
            pin = re.match(r"(?:==|>=|~=)\s*([0-9][A-Za-z0-9.+!-]*)", m.group(2))
            # For ">=" and "~=" this checks the lowest version the file allows.
            pkgs.append({"name": m.group(1).lower(), "version": pin.group(1) if pin else "unknown"})
        return pkgs

    def _parse_package_json(self, content: str) -> list[dict]:
        pkgs = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return pkgs
        for section in ("dependencies", "devDependencies"):
            for name, spec in data.get(section, {}).items():
                m = re.match(r"[\^~>=v\s]*(\d+\.\d+\.\d+[A-Za-z0-9.+-]*)", str(spec))
                pkgs.append({"name": name, "version": m.group(1) if m else "unknown"})
        return pkgs

    async def run(self, target: str, **kwargs: Any) -> list[dict]:
        manifest_content = kwargs.get("manifest_content", "")
        manifest_type = kwargs.get("manifest_type", "requirements.txt")

        if not manifest_content:
            return [{
                "tool": self.name,
                "title": "No manifest content provided",
                "severity": "info",
                "description": "Cannot scan dependencies without manifest content.",
                "location": "",
                "recommendation": "Provide a requirements.txt or package.json file.",
                "raw": "",
            }]

        if manifest_type == "requirements.txt":
            packages = self._parse_requirements_txt(manifest_content)
        else:
            packages = self._parse_package_json(manifest_content)

        if not packages:
            return [{
                "tool": self.name,
                "title": "No dependencies found in manifest",
                "severity": "info",
                "description": "Could not parse any pinned dependencies from the provided manifest.",
                "location": manifest_type,
                "recommendation": "Ensure the manifest contains pinned versions.",
                "raw": "",
            }]

        ecosystem = "PyPI" if manifest_type == "requirements.txt" else "npm"
        # Without a version OSV returns every advisory ever filed, so skip those.
        pinned = [p for p in packages if p["version"] != "unknown"]
        skipped = len(packages) - len(pinned)
        query = {"queries": [
            {"package": {"name": p["name"], "ecosystem": ecosystem}, "version": p["version"]}
            for p in pinned[:1000]
        ]}
        if not query["queries"]:
            return [{
                "tool": self.name,
                "title": "No versioned dependencies in manifest",
                "severity": "info",
                "description": f"{len(packages)} dependencies found but none has a version, so none was checked.",
                "location": manifest_type,
                "recommendation": "Pin dependency versions.",
                "raw": "",
            }]

        async with httpx.AsyncClient(timeout=30) as client:
            try:
                resp = await client.post("https://api.osv.dev/v1/querybatch", json=query)
                resp.raise_for_status()
                results = resp.json()["results"]
                ids = list(dict.fromkeys(v["id"] for r in results for v in r.get("vulns", [])))
                limit = asyncio.Semaphore(10)

                async def fetch(vuln_id: str) -> dict:
                    async with limit:
                        try:
                            r = await client.get(f"https://api.osv.dev/v1/vulns/{vuln_id}")
                            r.raise_for_status()
                            return r.json()
                        except Exception:
                            return {"id": vuln_id}

                details = dict(zip(ids, await asyncio.gather(*(fetch(i) for i in ids))))
            except Exception as e:
                return [{
                    "tool": self.name,
                    "title": "OSV API query failed",
                    "severity": "info",
                    "description": f"Failed to query OSV.dev, dependencies were NOT checked: {e}",
                    "location": "",
                    "recommendation": "Check network connectivity and try again.",
                    "raw": str(e),
                }]

        findings = []
        for i, q in enumerate(query["queries"]):
            pkg_name = q["package"]["name"]
            pkg_version = q["version"]
            for ref in results[i].get("vulns", []) if i < len(results) else []:
                vuln = details[ref["id"]]
                vuln_id = vuln.get("id", "unknown")
                summary = vuln.get("summary", "No summary available")
                severity = self._map_severity(vuln)
                aliases = ", ".join(vuln.get("aliases", []))
                findings.append({
                    "tool": self.name,
                    "title": f"{vuln_id}: {summary[:100]}",
                    "severity": severity,
                    "description": f"Package {pkg_name}@{pkg_version} is affected by {vuln_id}. {summary}",
                    "location": f"{manifest_type} → {pkg_name}@{pkg_version}",
                    "recommendation": f"Update {pkg_name} to a patched version. References: {aliases or vuln_id}",
                    "raw": json.dumps(vuln),
                })

        if not findings:
            findings.append({
                "tool": self.name,
                "title": "No known vulnerabilities found",
                "severity": "info",
                "description": f"Checked {len(query['queries'])} dependencies, no advisories found in OSV. Skipped {skipped} without a version.",
                "location": manifest_type,
                "recommendation": "Continue monitoring with regular scans.",
                "raw": "",
            })

        return findings

    def _map_severity(self, vuln: dict) -> str:
        if "database_specific" in vuln:
            severity = vuln["database_specific"].get("severity", "")
            if severity == "CRITICAL":
                return "critical"
            if severity == "HIGH":
                return "high"
            if severity == "MODERATE":
                return "medium"
            if severity == "LOW":
                return "low"
        if "severity" in vuln:
            for s in vuln.get("severity", []):
                if s.get("type") == "CVSS_V3":
                    score = s.get("score", "0")
                    try:
                        score = float(score)
                    except (ValueError, TypeError):
                        score = 0
                    if score >= 9.0:
                        return "critical"
                    if score >= 7.0:
                        return "high"
                    if score >= 4.0:
                        return "medium"
                    if score > 0:
                        return "low"
        return "medium"
