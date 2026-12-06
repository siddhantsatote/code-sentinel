from __future__ import annotations
from typing import Any

import httpx

from .base import Tool


class AuthzProbe(Tool):
    @property
    def name(self) -> str:
        return "authz_probe"

    @property
    def description(self) -> str:
        return "Probe endpoints for authorization bypasses: test with no auth, low-privilege token, and manipulated ID parameters. Non-destructive read-only checks."

    @property
    def schema(self) -> dict:
        return {
            "type": "object",
            "properties": {
                "base_url": {
                    "type": "string",
                    "description": "Base URL of the target API (e.g. https://api.example.com)",
                },
                "endpoints": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of endpoint paths to test (e.g. ['/api/v1/users/1', '/api/v1/admin/settings'])",
                },
                "low_priv_token": {
                    "type": "string",
                    "description": "A low-privilege bearer token for authorization testing",
                },
            },
            "required": ["base_url", "endpoints"],
        }

    async def run(self, target: str, **kwargs: Any) -> list[dict]:
        base_url = kwargs.get("base_url", target)
        endpoints = kwargs.get("endpoints", [])
        low_priv_token = kwargs.get("low_priv_token", "")

        if not endpoints:
            return [{
                "tool": self.name,
                "title": "No endpoints provided",
                "severity": "info",
                "description": "Cannot probe without endpoint paths.",
                "location": base_url,
                "recommendation": "Provide a list of endpoints to test.",
                "raw": "",
            }]

        findings = []
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                await client.get(base_url)
            except Exception as e:
                return [{
                    "tool": self.name,
                    "title": "Target unreachable",
                    "severity": "info",
                    "description": f"Could not connect to {base_url}, so no endpoint was tested: {type(e).__name__}",
                    "location": base_url,
                    "recommendation": "Check the base URL and try again.",
                    "raw": "",
                }]

            for ep in endpoints:
                url = base_url.rstrip("/") + "/" + ep.lstrip("/")

                no_auth_result = await self._test_no_auth(client, url)
                if no_auth_result:
                    findings.append(no_auth_result)

                if low_priv_token:
                    idor_result = await self._test_idor(client, url, low_priv_token)
                    if idor_result:
                        findings.append(idor_result)

                    low_priv_result = await self._test_low_priv(client, url, low_priv_token)
                    if low_priv_result:
                        findings.append(low_priv_result)

        if not findings:
            findings.append({
                "tool": self.name,
                "title": "No authorization issues detected",
                "severity": "info",
                "description": f"Tested {len(endpoints)} endpoints with auth bypass probes. None returned a successful response. This does not prove the API is secure.",
                "location": base_url,
                "recommendation": "Continue monitoring. Consider rate limiting and audit logging.",
                "raw": "",
            })

        return findings

    async def _test_no_auth(self, client: httpx.AsyncClient, url: str) -> dict | None:
        try:
            resp = await client.get(url, headers={"Accept": "application/json"}, follow_redirects=False)
            ctype = resp.headers.get("content-type", "")
            if "image" in ctype or "octet-stream" in ctype:
                return None
            if resp.status_code < 400 and resp.status_code != 302:
                body_snippet = resp.text[:200]
                return {
                    "tool": self.name,
                    "title": f"Endpoint accessible without authentication",
                    "severity": "critical" if resp.status_code < 300 else "high",
                    "description": f"GET {url} returned {resp.status_code} without any auth header. Response: {body_snippet}",
                    "location": url,
                    "recommendation": "Require authentication for this endpoint. Return 401 Unauthorized for unauthenticated requests.",
                    "raw": f"status={resp.status_code} body={body_snippet}",
                }
        except Exception:
            pass
        return None

    async def _test_low_priv(self, client: httpx.AsyncClient, url: str, token: str) -> dict | None:
        try:
            resp = await client.get(
                url,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                follow_redirects=False,
            )
            ctype = resp.headers.get("content-type", "")
            if "image" in ctype or "octet-stream" in ctype:
                return None
            if resp.status_code < 400:
                body_snippet = resp.text[:200]
                return {
                    "tool": self.name,
                    "title": f"Endpoint accessible with low-privilege token",
                    "severity": "high",
                    "description": f"GET {url} returned {resp.status_code} with a low-privilege token. This may indicate missing authorization checks. Response: {body_snippet}",
                    "location": url,
                    "recommendation": "Verify that proper authorization checks are in place. Return 403 Forbidden for unauthorized access.",
                    "raw": f"status={resp.status_code} body={body_snippet}",
                }
        except Exception:
            pass
        return None

    async def _test_idor(self, client: httpx.AsyncClient, url: str, token: str) -> dict | None:
        id_variants = ["1", "2", "9999", "admin"]
        for variant in id_variants:
            test_url = url.rstrip("/1234567890") + variant if any(c.isdigit() for c in url.rstrip("/").split("/")[-1]) else url
            try:
                resp = await client.get(
                    test_url,
                    headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                    follow_redirects=False,
                )
                ctype = resp.headers.get("content-type", "")
                if "image" in ctype or "octet-stream" in ctype:
                    continue
                if resp.status_code < 400 and test_url != url:
                    body_snippet = resp.text[:200]
                    resp2 = await client.get(
                        url,
                        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                        follow_redirects=False,
                    )
                    ctype2 = resp2.headers.get("content-type", "")
                    if "image" in ctype2 or "octet-stream" in ctype2:
                        continue
                    if resp2.status_code < 400 and resp.text == resp2.text:
                        return {
                            "tool": self.name,
                            "title": f"Potential IDOR: multiple IDs return same data",
                            "severity": "critical",
                            "description": f"GET {test_url} and {url} both returned {resp.status_code} with identical bodies, suggesting no ownership check.",
                            "location": url,
                            "recommendation": "Implement resource-level authorization checks. Verify the authenticated user owns or has permission to access the requested resource.",
                            "raw": f"status={resp.status_code}",
                        }
            except Exception:
                continue
        return None
