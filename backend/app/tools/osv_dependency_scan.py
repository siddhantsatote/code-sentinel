from __future__ import annotations
import json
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
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            parts = line.split("#")[0].strip()
            if "==" in parts:
                name, version = parts.split("==", 1)
                pkgs.append({"name": name.strip().lower(), "version": version.strip()})
            elif ">=" in parts or "<=" in parts or ">" in parts or "<" in parts:
                for sep in [">=", "<=", ">", "<", "!=", "~="]:
                    if sep in parts:
                        name, _ = parts.split(sep, 1)
                        pkgs.append({"name": name.strip().lower(), "version": "unknown"})
                        break
        return pkgs

    def _parse_package_json(self, content: str) -> list[dict]:
        pkgs = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return pkgs
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section, {})
            for name, version in deps.items():
                v = version.lstrip("^~>=<!")
                pkgs.append({"name": name, "version": v})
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

        query = {"queries": []}
        for pkg in packages:
            entry = {"package": {"name": pkg["name"], "ecosystem": "PyPI" if manifest_type == "requirements.txt" else "npm"}}
            if pkg["version"] and pkg["version"] != "unknown":
                entry["version"] = pkg["version"]
            query["queries"].append(entry)

        if not query["queries"]:
            return [{
                "tool": self.name,
                "title": "No dependencies found in manifest",
                "severity": "info",
                "description": "Could not parse any dependencies from the provided manifest.",
                "location": manifest_type,
                "recommendation": "Ensure the manifest contains valid dependency entries.",
                "raw": "",
            }]

        query["queries"] = query["queries"][:50]

        findings = []
        async with httpx.AsyncClient(timeout=30) as client:
            try:
                resp = await client.post("https://api.osv.dev/v1/querybatch", json=query)
                resp.raise_for_status()
                results = resp.json()
            except Exception as e:
                return [{
                    "tool": self.name,
                    "title": "OSV API query failed",
                    "severity": "info",
                    "description": f"Failed to query OSV.dev API: {e}",
                    "location": "",
                    "recommendation": "Check network connectivity and try again.",
                    "raw": str(e),
                }]

        for i, q in enumerate(query["queries"]):
            pkg_name = q["package"]["name"]
            pkg_version = q.get("version", "latest")
            vulns = results.get("results", [{}])[i].get("vulnerabilities", []) if i < len(results.get("results", [])) else []
            for vuln in vulns:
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
                "description": f"Scanned {len(packages)} dependencies, no CVEs found in OSV database.",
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
