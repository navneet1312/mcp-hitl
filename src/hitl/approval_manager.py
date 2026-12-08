"""
HITL Approval Manager (Stage 4: Governance)
===========================================
Orchestrates the Human-in-the-Loop permission gate and pending-request state machine.

State Machine:
  LOW risk          → AUTO_APPROVED (immediate execution)
  MODERATE / HIGH   → PENDING → APPROVED | REJECTED | EXPIRED

Supports pluggable approval channels via HITL_MODE:
  - "web"   (default): Suspends tool call until resolved via Web Dashboard / API
  - "slack" : Sends interactive Block Kit card to Slack + awaits webhook callback
  - "cli"   : Prompts in the terminal (stderr-safe)

When REDIS_URL is configured, pending requests live in Redis and ANY worker
can inspect `list_pending_dicts()` and call `await resolve(...)` to unblock
another worker's suspended call via Redis Pub/Sub.
"""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Awaitable, Callable

from src.hitl.slack_notifier import SlackApprovalNotifier
from src.hitl.state_store import ApprovalStateStore
from src.hitl.terminal_prompt import request_terminal_approval
from src.risk.classifier import ClassificationResult, RiskClassifier

logger = logging.getLogger("mcp-hitl.approval")


class ApprovalState(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    AUTO_APPROVED = "AUTO_APPROVED"


@dataclass
class ApprovalRequest:
    approval_id: str
    tool_name: str
    arguments: dict[str, Any]
    risk_result: ClassificationResult
    state: ApprovalState = ApprovalState.PENDING
    reason: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: datetime | None = None
    approver_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize for the Web Approval Queue API and Redis state store."""
        return {
            "approval_id": self.approval_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "risk_tier": self.risk_result.risk_tier.value,
            "base_risk": self.risk_result.base_risk.value,
            "escalation_reason": self.risk_result.escalation_reason,
            "description": self.risk_result.tool_description,
            "state": self.state.value,
            "reason": self.reason,
            "approver_id": self.approver_id,
            "created_at": self.created_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


ApprovalHandler = Callable[[ApprovalRequest], Awaitable[tuple[bool, str, str]]]


class ApprovalManager:
    """Central HITL gate managing async approval requests and state transitions."""

    def __init__(
        self,
        risk_classifier: RiskClassifier,
        timeout_seconds: float | None = None,
        mode: str | None = None,
        slack_notifier: SlackApprovalNotifier | None = None,
        state_store: ApprovalStateStore | None = None,
        custom_handler: ApprovalHandler | None = None,
    ):
        self._classifier = risk_classifier
        self._timeout = (
            float(timeout_seconds)
            if timeout_seconds is not None
            else float(os.getenv("HITL_APPROVAL_TIMEOUT_SECONDS", "120"))
        )
        self._mode = (mode or os.getenv("HITL_MODE", "web")).lower()
        self._slack = slack_notifier or SlackApprovalNotifier()
        self._state_store = state_store or ApprovalStateStore()
        self._custom_handler = custom_handler

        self._requests: dict[str, ApprovalRequest] = {}
        self._futures: dict[str, asyncio.Future[tuple[bool, str, str]]] = {}

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def state_backend(self) -> str:
        return self._state_store.backend

    async def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> tuple[ApprovalState, str, ClassificationResult, str | None]:
        """
        Evaluate a tool call through the risk engine and HITL gate.

        Returns:
            (state, reason, classification_result, approval_id)
        """
        result = self._classifier.classify(tool_name, arguments)

        if not result.risk_tier.requires_approval():
            return (
                ApprovalState.AUTO_APPROVED,
                "Auto-approved: Low-risk operation.",
                result,
                None,
            )

        approval_id = str(uuid.uuid4())[:8]
        request = ApprovalRequest(
            approval_id=approval_id,
            tool_name=tool_name,
            arguments=arguments,
            risk_result=result,
        )
        self._requests[approval_id] = request

        # Subscribe to Redis Pub/Sub BEFORE saving PENDING state so fast cross-worker
        # approvals cannot race ahead of subscription.
        pubsub = None
        if self._state_store.backend == "redis" and self._custom_handler is None and self._mode != "cli":
            pubsub = await self._state_store.subscribe_decision(approval_id)

        await self._state_store.save(approval_id, request.to_dict())

        logger.info(
            "HITL gate paused tool=%s risk=%s approval_id=%s mode=%s store=%s",
            tool_name,
            result.risk_tier.value,
            approval_id,
            self._mode,
            self._state_store.backend,
        )

        # 1. Custom handler (for tests / embedded flows)
        if self._custom_handler is not None:
            try:
                approved, reason, approver = await asyncio.wait_for(
                    self._custom_handler(request), timeout=self._timeout
                )
                return await self._finalize(request, approved=approved, reason=reason, approver_id=approver)
            except asyncio.TimeoutError:
                return await self._expire(request)

        # 2. CLI terminal prompt mode
        if self._mode == "cli":
            approved, reason, timed_out = await request_terminal_approval(
                result=result,
                arguments=arguments,
                timeout_seconds=int(self._timeout),
            )
            if timed_out:
                return await self._expire(request)
            return await self._finalize(
                request, approved=approved, reason=reason, approver_id="terminal_operator"
            )

        # 3. Asynchronous Web Dashboard / Slack / Multi-worker Redis PubSub mode
        loop = asyncio.get_running_loop()
        future: asyncio.Future[tuple[bool, str, str]] = loop.create_future()
        self._futures[approval_id] = future

        if self._mode == "slack" or self._slack.is_configured:
            await self._slack.send_approval_request(request)

        try:
            if pubsub is not None:
                local_task = asyncio.shield(future)
                redis_task = asyncio.create_task(
                    self._state_store.wait_for_decision(pubsub, approval_id, self._timeout)
                )
                done, pending = await asyncio.wait(
                    {local_task, redis_task},
                    timeout=self._timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for p in pending:
                    p.cancel()
                if not done:
                    raise asyncio.TimeoutError
                approved, reason, approver_id = next(iter(done)).result()
            else:
                approved, reason, approver_id = await asyncio.wait_for(
                    future, timeout=self._timeout
                )
            return await self._finalize(
                request, approved=approved, reason=reason, approver_id=approver_id
            )
        except asyncio.TimeoutError:
            return await self._expire(request)
        finally:
            self._futures.pop(approval_id, None)

    async def resolve(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str = "",
        approver_id: str = "web_operator",
    ) -> bool:
        """
        Resolve a pending approval request locally OR across workers via Redis.
        Returns True if a PENDING request existed (locally or in Redis) and was resolved.
        """
        default_reason = (
            f"Approved by {approver_id}." if approved else f"Rejected by {approver_id}."
        )
        final_reason = reason.strip() or default_reason

        req = self._requests.get(approval_id)
        future = self._futures.get(approval_id)

        if self._state_store.backend == "redis":
            if req is not None and req.state != ApprovalState.PENDING:
                return False
            resolved_at_iso = datetime.now(timezone.utc).isoformat()
            ok = await self._state_store.resolve_and_publish(
                approval_id,
                approved=approved,
                reason=final_reason,
                approver_id=approver_id,
                resolved_at_iso=resolved_at_iso,
            )
            if ok and future is not None and not future.done():
                future.set_result((approved, final_reason, approver_id))
            return ok

        if req is None or req.state != ApprovalState.PENDING:
            return False
        if future is not None and not future.done():
            future.set_result((approved, final_reason, approver_id))
            return True
        return False

    async def _finalize(
        self,
        request: ApprovalRequest,
        *,
        approved: bool,
        reason: str,
        approver_id: str,
    ) -> tuple[ApprovalState, str, ClassificationResult, str]:
        request.state = ApprovalState.APPROVED if approved else ApprovalState.REJECTED
        request.reason = reason
        request.approver_id = approver_id
        request.resolved_at = datetime.now(timezone.utc)
        await self._state_store.save(request.approval_id, request.to_dict())
        return request.state, reason, request.risk_result, request.approval_id

    async def _expire(self, request: ApprovalRequest) -> tuple[ApprovalState, str, ClassificationResult, str]:
        reason = f"Approval expired after {self._timeout}s without human response."
        request.state = ApprovalState.EXPIRED
        request.reason = reason
        request.approver_id = "system_timeout"
        request.resolved_at = datetime.now(timezone.utc)
        await self._state_store.save(request.approval_id, request.to_dict())
        return ApprovalState.EXPIRED, reason, request.risk_result, request.approval_id

    def get_pending_requests(self) -> list[ApprovalRequest]:
        return [r for r in self._requests.values() if r.state == ApprovalState.PENDING]

    def get_all_requests(self) -> list[ApprovalRequest]:
        return sorted(self._requests.values(), key=lambda r: r.created_at, reverse=True)

    async def list_pending_dicts(self) -> list[dict[str, Any]]:
        if self._state_store.backend == "redis":
            return await self._state_store.list_pending()
        return [r.to_dict() for r in self.get_pending_requests()]

    async def list_recent_dicts(self, limit: int = 20) -> list[dict[str, Any]]:
        if self._state_store.backend == "redis":
            return await self._state_store.list_recent(limit=limit)
        return [r.to_dict() for r in self.get_all_requests()[:limit]]

    async def close(self) -> None:
        await self._state_store.close()
