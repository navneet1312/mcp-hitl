"""
Governance Pipeline Helper (Stages 3–6)
========================================
Every MCP tool calls `run_governed_tool()` instead of executing its adapter
directly, guaranteeing uniform classification, HITL gating, error sanitization,
and immutable audit logging.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Awaitable, Callable

from fastmcp import FastMCP

from src.hitl.approval_manager import ApprovalState

logger = logging.getLogger("mcp-hitl.pipeline")


async def run_governed_tool(
    mcp: FastMCP,
    tool_name: str,
    arguments: dict[str, Any],
    execute_fn: Callable[[], Awaitable[Any]],
) -> dict[str, Any]:
    """
    Execute a tool call through Stages 3–6 of the governance pipeline.

    Returns a structured JSON-serializable response for the AI agent.
    """
    start_ms = time.monotonic()

    # ── Stages 3 + 4: Risk Classification & HITL Gate ────────────────────────
    state, reason, classification, approval_id = await mcp.approval_manager.evaluate(
        tool_name=tool_name,
        arguments=arguments,
    )

    if not mcp.audit_logger.is_initialized:
        await mcp.audit_logger.initialize()

    if state in (ApprovalState.REJECTED, ApprovalState.EXPIRED):
        latency_ms = int((time.monotonic() - start_ms) * 1000)
        req = mcp.approval_manager._requests.get(approval_id) if approval_id else None
        approver_id = (
            req.approver_id
            if req and req.approver_id
            else ("system_timeout" if state == ApprovalState.EXPIRED else "human_operator")
        )
        request_id = await mcp.audit_logger.log(
            tool_name=tool_name,
            arguments=arguments,
            base_risk=classification.base_risk.value,
            final_risk=classification.risk_tier.value,
            escalation_reason=classification.escalation_reason,
            approval_state=state.value,
            approver_id=approver_id,
            approval_id=approval_id,
            result_status=state.value,
            result_summary=reason,
            latency_ms=latency_ms,
        )
        return {
            "success": False,
            "data": None,
            "message": f"Execution halted ({state.value}): {reason}",
            "request_id": request_id,
            "approval_id": approval_id,
            "risk_tier": classification.risk_tier.value,
            "approval_state": state.value,
            "latency_ms": latency_ms,
        }

    # ── Stage 5: Resilient Tool Execution ────────────────────────────────────
    try:
        data = await execute_fn()
        result_status = "SUCCESS"
        result_summary = "Tool executed successfully."
        success = True
        message = "OK"
    except Exception as exc:
        logger.warning("Tool %s failed: %s", tool_name, exc)
        data = None
        result_status = "ERROR"
        # Never leak raw stack traces or credentials into the LLM context
        result_summary = f"{type(exc).__name__}: {str(exc)[:240]}"
        success = False
        message = f"Tool execution failed: {result_summary}"

    total_latency_ms = int((time.monotonic() - start_ms) * 1000)

    # ── Stage 6: Immutable Audit Log ─────────────────────────────────────────
    approver = None
    if approval_id is not None:
        req = mcp.approval_manager._requests.get(approval_id)
        approver = req.approver_id if req else "human_operator"

    request_id = await mcp.audit_logger.log(
        tool_name=tool_name,
        arguments=arguments,
        base_risk=classification.base_risk.value,
        final_risk=classification.risk_tier.value,
        escalation_reason=classification.escalation_reason,
        approval_state=state.value,
        approver_id=approver,
        approval_id=approval_id,
        result_status=result_status,
        result_summary=result_summary,
        latency_ms=total_latency_ms,
    )

    return {
        "success": success,
        "data": data,
        "message": message,
        "request_id": request_id,
        "approval_id": approval_id,
        "risk_tier": classification.risk_tier.value,
        "approval_state": state.value,
        "latency_ms": total_latency_ms,
    }
