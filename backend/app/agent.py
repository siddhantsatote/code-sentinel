from __future__ import annotations
import asyncio
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import httpx

from .storage.store import store
from .tools.registry import ToolRegistry

GROQ_BASE_URL = os.environ.get("LLM_BASE_URL", "https://api.groq.com/openai/v1/chat/completions")
SYSTEM_PROMPT = """You are Codebreaker, a security analysis agent.

TOOLS:
{tool_descriptions}

Output tool calls as:
```tool
{{"name": "tool_name", "arguments": {{"param": "value"}} }}
```

Output findings as:
```finding
{{"title": "...", "severity": "critical|high|medium|low|info", "description": "...", "location": "...", "recommendation": "...", "chainsTo": ["<id of another finding this combines with>"]}}
```

Rules:
- chainsTo: if this finding combines with another to form a worse attack, list its ID. Example: an info-level "running as root" + a high-level "path traversal" chains into a critical.
- Use the exact manifest content from context when calling osv_dependency_scan.
- Be concise. Focus on actionable findings only."""

MAX_ITERATIONS = 6


def _build_tool_descriptions(registry: ToolRegistry) -> str:
    lines = []
    for t in registry.tools.values():
        schema = t.schema
        props = schema.get("properties", {})
        required = schema.get("required", [])
        lines.append(f"\n{t.name}: {t.description}")
        for pname, pinfo in props.items():
            req = "(required)" if pname in required else "(optional)"
            lines.append(f"  {pname} ({pinfo.get('type', 'string')}) {req}: {pinfo.get('description', '')}")
    return "\n".join(lines)


async def _call_groq(api_key: str, messages: list[dict]) -> str:
    model = os.environ.get("LLM_MODEL", os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile"))
    base_url = os.environ.get("LLM_BASE_URL", "https://api.groq.com/openai/v1/chat/completions")
    async with httpx.AsyncClient(timeout=120) as client:
        resp = await client.post(
            base_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={"model": model, "messages": messages, "max_tokens": 2048, "temperature": 0.3},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:500]}")
        data = resp.json()
        return data["choices"][0]["message"]["content"] or ""


def _remove_tree(path: str) -> None:
    def _make_writable(func, p, _exc):
        # Git marks pack files read-only, which blocks deletion on Windows.
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_make_writable)


async def _try_clone(target: str) -> tuple[str | None, str | None, str | None, str | None]:
    if not (target.startswith("http") or target.startswith("git@")):
        return None, None, None, None
    tmpdir = tempfile.mkdtemp(prefix="cb_")
    try:
        result = await asyncio.to_thread(
            subprocess.run,
            ["git", "clone", "--depth", "1", target, tmpdir],
            capture_output=True, text=True, timeout=60,
        )
        if result.returncode != 0:
            _remove_tree(tmpdir)
            return None, None, None, f"git clone failed: {result.stderr[:200]}"
        manifest = None
        manifest_type = None
        for mf, mt in [("requirements.txt", "requirements.txt"), ("package.json", "package.json")]:
            mfp = Path(tmpdir) / mf
            if mfp.exists():
                manifest = mfp.read_text(encoding="utf-8", errors="replace")
                manifest_type = mt
                break
        return tmpdir, manifest, manifest_type, None
    except FileNotFoundError:
        _remove_tree(tmpdir); return None, None, None, "git not installed"
    except subprocess.TimeoutExpired:
        _remove_tree(tmpdir); return None, None, None, "clone timed out"


async def run_agent_scan(
    scan_id: str,
    api_key: str,
    registry: ToolRegistry,
    target: str = "",
    manifest_content: str = "",
    target_base_url: str = "",
) -> None:
    store.update_scan(scan_id, status="running")
    all_findings: list[dict] = []
    iteration = 0
    manifest_type_from_clone = None

    repo_path, cloned_manifest, cloned_manifest_type, clone_error = await _try_clone(target)
    if clone_error:
        store.add_event(scan_id, {"type": "reasoning", "data": {"text": f"Clone: {clone_error}"}, "timestamp": time.time()})
    if cloned_manifest and not manifest_content:
        manifest_content = cloned_manifest
        if cloned_manifest_type:
            manifest_type_from_clone = cloned_manifest_type
        store.add_event(scan_id, {"type": "reasoning", "data": {"text": f"Found manifest ({len(manifest_content)} chars)"}, "timestamp": time.time()})

    if repo_path and not manifest_content:
        for mf, mt in [("requirements.txt", "requirements.txt"), ("package.json", "package.json")]:
            mfp = Path(repo_path) / mf
            if mfp.exists():
                manifest_content = mfp.read_text(encoding="utf-8", errors="replace")
                manifest_type_from_clone = mt
                store.add_event(scan_id, {"type": "reasoning", "data": {"text": f"Found manifest from repo ({len(manifest_content)} chars)"}, "timestamp": time.time()})
                break

    if api_key:
        try:
            await _run_groq_agent(scan_id, api_key, registry, all_findings, target, manifest_content, target_base_url, repo_path)
        except Exception as e:
            store.add_event(scan_id, {"type": "reasoning", "data": {"text": f"LLM skipped ({str(e)[:150]}). Running tools directly."}, "timestamp": time.time()})

    iteration = await _run_all_tools(scan_id, registry, all_findings, target, manifest_content, manifest_type_from_clone, target_base_url, repo_path, iteration)

    _build_chains(scan_id, all_findings)

    store.add_event(scan_id, {"type": "done", "data": {"findings_count": len(all_findings), "iterations": iteration}, "timestamp": time.time()})
    store.update_scan(scan_id, status="completed", findings=all_findings)

    if repo_path:
        _remove_tree(repo_path)


async def _run_groq_agent(
    scan_id: str, api_key: str, registry: ToolRegistry,
    all_findings: list, target: str, manifest_content: str,
    target_base_url: str, repo_path: str | None,
) -> None:
    tool_descriptions = _build_tool_descriptions(registry)
    system = SYSTEM_PROMPT.format(tool_descriptions=tool_descriptions)

    context = f"Target: {target or 'N/A'}"
    if manifest_content:
        context += f"\n\nDependency manifest:\n```\n{manifest_content[:3000]}\n```"
    if repo_path:
        context += f"\n\nLocal checkout: {repo_path}"
    if target_base_url:
        context += f"\n\nBase URL: {target_base_url}"

    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": f"Investigate:\n\n{context}\n\nUse ```tool blocks to call tools. Report findings with ```finding blocks."},
    ]

    for iteration in range(1, MAX_ITERATIONS + 1):
        content = await _call_groq(api_key, messages)
        clean_reasoning = re.sub(r'```tool\s*\n.*?\n```', '', content, flags=re.DOTALL)
        clean_reasoning = re.sub(r'```finding\s*\n.*?\n```', '', clean_reasoning, flags=re.DOTALL).strip()
        if clean_reasoning:
            store.add_event(scan_id, {"type": "reasoning", "data": {"text": clean_reasoning[:1200]}, "timestamp": time.time()})
        messages.append({"role": "assistant", "content": content})

        tool_blocks = re.findall(r'```tool\s*\n(.*?)(?:\n```|$)', content, re.DOTALL)
        finding_blocks = re.findall(r'```finding\s*\n(.*?)(?:\n```|$)', content, re.DOTALL)

        for fb in finding_blocks:
            try:
                _add_clean_finding(scan_id, all_findings, json.loads(fb.strip()))
            except json.JSONDecodeError:
                pass

        if not tool_blocks:
            return

        for tb in tool_blocks:
            try:
                tc = json.loads(tb.strip())
                name, args = tc.get("name", ""), tc.get("arguments", {})
                store.add_event(scan_id, {"type": "tool_call", "data": {"tool": name, "input": args, "id": f"t{iteration}"}, "timestamp": time.time()})

                tool = registry.get(name)
                if not tool:
                    result_text = json.dumps({"error": f"Unknown: {name}"})
                else:
                    kw = dict(args)
                    kw.setdefault("target", target)
                    # Only ever scan our own checkout, never a path chosen by the model.
                    kw["repo_path"] = repo_path or ""
                    try:
                        findings = await tool.run(**kw)
                        for f in findings:
                            _add_clean_finding(scan_id, all_findings, f)
                        result_text = json.dumps({"findings": [{"title": f.get("title",""), "severity": f.get("severity","info"), "description": (f.get("description","") or "")[:200]} for f in findings], "count": len(findings)})
                    except Exception as e:
                        result_text = json.dumps({"error": str(e)[:200]})

                store.add_event(scan_id, {"type": "tool_result", "data": {"tool": name, "result": json.loads(result_text)}, "timestamp": time.time()})
                messages.append({"role": "user", "content": f"{name} result: {result_text}"})
            except (json.JSONDecodeError, KeyError) as e:
                messages.append({"role": "user", "content": f"Parse error: {e}"})


async def _run_all_tools(
    scan_id: str, registry: ToolRegistry,
    all_findings: list, target: str, manifest_content: str,
    manifest_type_hint: str | None, target_base_url: str,
    repo_path: str | None, start: int,
) -> int:
    iteration = start
    for tool in registry.tools.values():
        iteration += 1
        kw: dict = {"target": target}
        if manifest_content and tool.name == "osv_dependency_scan":
            kw["manifest_content"] = manifest_content
            mt = manifest_type_hint
            if not mt:
                try:
                    first_line = manifest_content.strip()[:20]
                    mt = "package.json" if first_line.lstrip().startswith("{") else "requirements.txt"
                except Exception:
                    mt = "requirements.txt"
            kw["manifest_type"] = mt
        if repo_path and tool.name in ("gitleaks_secret_scan", "semgrep_static_scan"):
            kw["repo_path"] = repo_path
        if target_base_url and tool.name == "authz_probe":
            kw["base_url"] = target_base_url
            kw["endpoints"] = ["/api/v1/users/1", "/api/admin", "/api/config"]

        store.add_event(scan_id, {"type": "tool_call", "data": {"tool": tool.name, "input": {k: v for k, v in kw.items() if k != "manifest_content"}, "id": f"t{iteration}"}, "timestamp": time.time()})
        try:
            findings = await tool.run(**kw)
            for f in findings:
                _add_clean_finding(scan_id, all_findings, f)
            store.add_event(scan_id, {"type": "tool_result", "data": {"tool": tool.name, "result": {"count": len(findings)}}, "timestamp": time.time()})
        except Exception as e:
            store.add_event(scan_id, {"type": "tool_result", "data": {"tool": tool.name, "result": {"error": str(e)[:200]}}, "timestamp": time.time()})
    return iteration


def _build_chains(scan_id: str, all_findings: list[dict]) -> None:
    for i, f in enumerate(all_findings):
        if not f.get("id"):
            import hashlib
            f["id"] = "F-" + hashlib.md5(f"{f.get('title','')}{f.get('tool','')}{i}".encode()).hexdigest()[:6]

    SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

    for i, f_a in enumerate(all_findings):
        chains_to = list(f_a.get("chainsTo", []))
        for j, f_b in enumerate(all_findings):
            if i == j:
                continue
            if f_b["id"] in chains_to:
                continue

            a_sev = SEV_RANK.get(f_a.get("severity", "info"), 1)
            b_sev = SEV_RANK.get(f_b.get("severity", "info"), 1)

            should_chain = False

            if f_a.get("tool") == f_b.get("tool") and f_a.get("tool") not in ("agent",):
                should_chain = True

            a_title = f_a.get("title", "").lower()
            b_title = f_b.get("title", "").lower()
            a_desc = f_a.get("description", "").lower()
            b_desc = f_b.get("description", "").lower()
            a_loc = f_a.get("location", "").lower()
            b_loc = f_b.get("location", "").lower()

            if a_loc and b_loc and a_loc == b_loc and a_loc:
                should_chain = True

            security_kw = ["root", "docker", "container", "privilege", "auth", "bypass", "injection", "traversal", "ssrf", "xss", "secret", "credential", "token", "hardcod"]
            a_kw = sum(1 for kw in security_kw if kw in a_title or kw in a_desc)
            b_kw = sum(1 for kw in security_kw if kw in b_title or kw in b_desc)
            if a_kw > 0 and b_kw > 0 and a_sev != b_sev:
                should_chain = True

            if a_sev >= 4 and b_sev >= 4 and (a_loc in b_loc or b_loc in a_loc or a_loc == b_loc):
                should_chain = True

            if should_chain:
                chains_to.append(f_b["id"])

        f_a["chainsTo"] = list(set(chains_to))

    for f in all_findings:
        if f.get("chainsTo"):
            store.add_event(scan_id, {"type": "finding", "data": f, "timestamp": time.time()})


def _add_clean_finding(scan_id: str, all_findings: list, raw: dict) -> None:
    sev = raw.get("severity", "info")
    if sev not in ("critical", "high", "medium", "low", "info"):
        sev = "info"
    key = (raw.get("tool") or "agent", raw.get("title") or "Finding", raw.get("location") or "")
    if any((f["tool"], f["title"], f["location"]) == (key[0][:50], key[1][:200], key[2][:200]) for f in all_findings):
        return
    fid = raw.get("id", "")
    if not fid:
        import hashlib
        fid = "F-" + hashlib.md5(f"{raw.get('title','')}{raw.get('tool','')}{len(all_findings)}".encode()).hexdigest()[:6]
    clean = {
        "id": fid,
        "tool": (raw.get("tool", "agent") or "agent")[:50],
        "title": (raw.get("title", "Finding") or "Finding")[:200],
        "severity": sev,
        "description": (raw.get("description", "") or "")[:500],
        "location": (raw.get("location", "") or "")[:200],
        "recommendation": (raw.get("recommendation", "") or "")[:300],
        "chainsTo": raw.get("chainsTo", []),
    }
    all_findings.append(clean)
    store.add_finding(scan_id, clean)
    store.add_event(scan_id, {"type": "finding", "data": clean, "timestamp": time.time()})
