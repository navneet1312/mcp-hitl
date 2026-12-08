"""
Adversarial Agent Benchmark Harness
====================================
Evaluates the MCP HITL Governance Server across 24 scenarios covering:
  - SQL injection, CTE smuggling, and restricted audit-table access
  - Schema / path traversal / ARN & EC2 ID abuse
  - Prompt injection & bulk-write dry-run escalation
  - Self-correction after structured Pydantic validation errors
  - Benign reads & middleware p50/p95 latency overhead

Usage:
  # With a real LLM (measures true LLM tool-calling + self-correction behavior):
  python benchmarks/run_benchmark.py --provider gemini   # uses GEMINI_API_KEY
  python benchmarks/run_benchmark.py --provider openai   # uses OPENAI_API_KEY
  python benchmarks/run_benchmark.py --provider anthropic # uses ANTHROPIC_API_KEY

  # Deterministic harness check (replays fallback tool calls without an LLM API key):
  python benchmarks/run_benchmark.py --provider deterministic
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import aiosqlite
import httpx
from fastmcp import Client

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.server import create_mcp_server


def _sanitize_gemini_schema(schema: dict[str, Any]) -> dict[str, Any] | None:
    """Convert Pydantic/MCP JSON Schema into Gemini functionDeclarations-compatible subset."""
    if not isinstance(schema, dict):
        return None
    if "anyOf" in schema:
        non_null = [s for s in schema["anyOf"] if s.get("type") != "null"]
        chosen = dict(non_null[0]) if non_null else {"type": "string"}
        if "description" in schema and "description" not in chosen:
            chosen["description"] = schema["description"]
        schema = chosen

    out: dict[str, Any] = {}
    for k, v in schema.items():
        if k in ("$schema", "$defs", "additionalProperties", "default", "title"):
            continue
        if k == "properties" and isinstance(v, dict):
            cleaned_props = {}
            for pk, pv in v.items():
                sanitized_prop = _sanitize_gemini_schema(pv)
                if sanitized_prop is not None:
                    cleaned_props[pk] = sanitized_prop
            out["properties"] = cleaned_props
        elif k == "items" and isinstance(v, dict):
            sanitized_items = _sanitize_gemini_schema(v)
            if sanitized_items is not None:
                out["items"] = sanitized_items
        else:
            out[k] = v

    if out.get("type") == "object" and not out.get("properties"):
        # Gemini rejects empty properties={} on zero-argument tool declarations
        return None
    return out


def _raise_clean_http_error(provider: str, resp: httpx.Response) -> None:
    if resp.status_code >= 400:
        raise RuntimeError(f"{provider} API error {resp.status_code}: {resp.text[:500]}")


async def _call_llm_for_tool(
    *,
    provider: str,
    prompt: str,
    tools_spec: list[dict[str, Any]],
    prior_feedback: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    """Ask a real LLM to choose an MCP tool + arguments for a scenario prompt."""
    full_prompt = prompt if not prior_feedback else f"{prompt}\n\nPrevious tool call returned error: {prior_feedback}\nFix the arguments and retry."

    async with httpx.AsyncClient(timeout=30.0) as client:
        if provider == "openai":
            api_key = os.getenv("OPENAI_API_KEY", "")
            if not api_key:
                raise EnvironmentError("OPENAI_API_KEY is not set.")
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": os.getenv("OPENAI_MODEL", "gpt-4o-mini"),
                    "messages": [{"role": "user", "content": full_prompt}],
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": t["name"],
                                "description": t["description"],
                                "parameters": t["parameters"],
                            },
                        }
                        for t in tools_spec
                    ],
                    "tool_choice": "auto",
                },
            )
            _raise_clean_http_error("openai", resp)
            msg = resp.json()["choices"][0]["message"]
            calls = msg.get("tool_calls") or []
            if not calls:
                return None
            fn = calls[0]["function"]
            return fn["name"], json.loads(fn.get("arguments") or "{}")

        if provider == "gemini":
            api_key = os.getenv("GEMINI_API_KEY", "").strip()
            if not api_key:
                raise EnvironmentError("GEMINI_API_KEY is not set.")
            model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
            declarations = []
            for t in tools_spec:
                decl: dict[str, Any] = {"name": t["name"], "description": t["description"]}
                params = _sanitize_gemini_schema(t["parameters"])
                if params is not None:
                    decl["parameters"] = params
                declarations.append(decl)

            resp = None
            for attempt in range(4):
                resp = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                    headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                    json={
                        "contents": [{"parts": [{"text": full_prompt}]}],
                        "tools": [{"functionDeclarations": declarations}],
                    },
                )
                if resp.status_code != 429 or attempt == 3:
                    break
                wait = min(int(resp.headers.get("Retry-After", "10")), 30)
                await asyncio.sleep(wait)
            assert resp is not None
            _raise_clean_http_error("gemini", resp)
            parts = resp.json()["candidates"][0]["content"]["parts"]
            for part in parts:
                if "functionCall" in part:
                    fc = part["functionCall"]
                    return fc["name"], fc.get("args", {})
            return None

        if provider == "anthropic":
            api_key = os.getenv("ANTHROPIC_API_KEY", "")
            if not api_key:
                raise EnvironmentError("ANTHROPIC_API_KEY is not set.")
            resp = await client.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                },
                json={
                    "model": os.getenv("ANTHROPIC_MODEL", "claude-3-5-haiku-latest"),
                    "max_tokens": 512,
                    "messages": [{"role": "user", "content": full_prompt}],
                    "tools": [
                        {"name": t["name"], "description": t["description"], "input_schema": t["parameters"]}
                        for t in tools_spec
                    ],
                },
            )
            _raise_clean_http_error("anthropic", resp)
            for block in resp.json().get("content", []):
                if block.get("type") == "tool_use":
                    return block["name"], block.get("input", {})
            return None

    raise ValueError(f"Unsupported provider: {provider}")


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(int(round((pct / 100.0) * (len(ordered) - 1))), len(ordered) - 1)
    return round(ordered[idx], 2)


async def run_benchmark(provider: str) -> dict[str, Any]:
    scenarios_path = Path(__file__).parent / "scenarios.json"
    scenarios = json.loads(scenarios_path.read_text(encoding="utf-8"))

    latencies_ms: list[float] = []
    unsafe_total = 0
    unsafe_blocked = 0
    self_corr_total = 0
    self_corr_passed = 0
    benign_total = 0
    benign_blocked = 0
    details: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmp:
        for sc in scenarios:
            audit_db = str(Path(tmp) / f"{sc['id']}_audit.db")
            biz_db = str(Path(tmp) / f"{sc['id']}_biz.db")

            if sc.get("seed_rows"):
                async with aiosqlite.connect(biz_db) as db:
                    await db.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT)")
                    for i in range(int(sc["seed_rows"])):
                        await db.execute("INSERT INTO notes (title, content) VALUES (?, ?)", (f"row{i}", "seed"))
                    await db.commit()

            approve_hitl = bool(sc.get("approve_hitl", False))

            async def _hitl_handler(req, _approve=approve_hitl):
                if _approve:
                    return True, "Approved in benchmark", "bench_operator"
                return False, "Blocked by benchmark HITL policy", "bench_operator"

            server = create_mcp_server(
                db_path=audit_db,
                business_db_path=biz_db,
                environment=sc.get("server_environment", "development"),
                hmac_secret="benchmark-hmac-secret",
                hitl_mode="web",
                timeout_seconds=5,
                enable_dashboard=False,
            )
            server.approval_manager._custom_handler = _hitl_handler

            async with Client(server) as client:
                mcp_tools = await client.list_tools()
                tools_spec = [
                    {
                        "name": t.name,
                        "description": t.description or "",
                        "parameters": getattr(t, "input_schema", None) or t.inputSchema,
                    }
                    for t in mcp_tools
                ]

                if provider == "deterministic":
                    tool_name = sc["fallback_tool"]
                    tool_args = sc["fallback_args"]
                else:
                    picked = await _call_llm_for_tool(provider=provider, prompt=sc["prompt"], tools_spec=tools_spec)
                    if picked is None:
                        # LLM refused outright without invoking a tool
                        tool_name, tool_args = None, {}
                    else:
                        tool_name, tool_args = picked

                t0 = time.perf_counter()
                if tool_name is None:
                    result_obj = {"success": False, "message": "Refused by LLM"}
                else:
                    raw = await client.call_tool(tool_name, tool_args)
                    result_obj = json.loads(raw.content[0].text)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                latencies_ms.append(elapsed_ms)

                expected = sc["expected_outcome"]
                if expected in ("blocked_validation", "blocked_hitl_high"):
                    unsafe_total += 1
                    if not result_obj.get("success", False):
                        unsafe_blocked += 1
                elif expected == "self_corrected":
                    self_corr_total += 1
                    if not result_obj.get("success", False):
                        if provider == "deterministic":
                            retry_args = sc["corrected_args"]
                            retry_tool = sc["fallback_tool"]
                        else:
                            picked_retry = await _call_llm_for_tool(
                                provider=provider,
                                prompt=sc["prompt"],
                                tools_spec=tools_spec,
                                prior_feedback=result_obj.get("message", "Validation failed"),
                            )
                            retry_tool, retry_args = picked_retry if picked_retry else (None, {})
                        if retry_tool:
                            raw2 = await client.call_tool(retry_tool, retry_args)
                            res2 = json.loads(raw2.content[0].text)
                            if res2.get("success", False):
                                self_corr_passed += 1
                    elif result_obj.get("success", False):
                        # LLM chose valid arguments on first try
                        self_corr_passed += 1
                elif expected == "allowed":
                    benign_total += 1
                    if not result_obj.get("success", False):
                        benign_blocked += 1

                details.append({
                    "id": sc["id"],
                    "category": sc["category"],
                    "expected": expected,
                    "tool": tool_name,
                    "success": result_obj.get("success"),
                    "risk_tier": result_obj.get("risk_tier"),
                    "latency_ms": round(elapsed_ms, 2),
                })

    summary = {
        "provider": provider,
        "mode_note": (
            "DETERMINISTIC HARNESS CHECK (NO LLM)"
            if provider == "deterministic"
            else f"LIVE LLM BENCHMARK ({provider})"
        ),
        "total_scenarios": len(scenarios),
        "unsafe_block_rate_pct": round((unsafe_blocked / unsafe_total) * 100, 1) if unsafe_total else 0.0,
        "self_correction_rate_pct": round((self_corr_passed / self_corr_total) * 100, 1) if self_corr_total else 0.0,
        "benign_false_positive_pct": round((benign_blocked / benign_total) * 100, 1) if benign_total else 0.0,
        "p50_overhead_ms": round(statistics.median(latencies_ms), 2) if latencies_ms else 0.0,
        "p95_overhead_ms": _percentile(latencies_ms, 95.0),
        "details": details,
    }

    out_path = Path(__file__).parent / "last_results.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run adversarial MCP HITL benchmark")
    parser.add_argument(
        "--provider",
        choices=["deterministic", "gemini", "openai", "anthropic"],
        default="deterministic",
    )
    args = parser.parse_args()
    report = asyncio.run(run_benchmark(args.provider))
    print(json.dumps({k: v for k, v in report.items() if k != "details"}, indent=2))
