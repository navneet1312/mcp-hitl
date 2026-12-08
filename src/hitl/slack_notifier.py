"""
Slack Block Kit HITL Notifier
==============================
Dispatches interactive Approve / Reject cards to a configured Slack channel
and verifies Slack webhook signatures (HMAC-SHA256) on incoming callbacks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from src.hitl.approval_manager import ApprovalRequest

logger = logging.getLogger("mcp-hitl.slack")


class SlackApprovalNotifier:
    """Sends Block Kit approval cards and validates Slack interactivity webhooks."""

    def __init__(
        self,
        bot_token: str | None = None,
        channel_id: str | None = None,
        signing_secret: str | None = None,
    ):
        self._token = bot_token or os.getenv("SLACK_BOT_TOKEN", "")
        self._channel = channel_id or os.getenv("SLACK_APPROVAL_CHANNEL", "")
        self._signing_secret = signing_secret or os.getenv("SLACK_SIGNING_SECRET", "")

    @property
    def is_configured(self) -> bool:
        return bool(self._token and self._channel and "your_" not in self._token)

    def build_blocks(self, req: "ApprovalRequest") -> list[dict[str, Any]]:
        """Build Slack Block Kit payload with Approve and Reject buttons."""
        args_pretty = json.dumps(req.arguments, indent=2)[:1500]
        escalation_line = (
            f"\n*Escalation:* :arrow_up: {req.risk_result.escalation_reason}"
            if req.risk_result.escalation_reason
            else ""
        )
        return [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{req.risk_result.risk_tier.emoji()} HITL Approval Required: {req.tool_name}",
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        f"*Approval ID:* `{req.approval_id}`\n"
                        f"*Risk Tier:* `{req.risk_result.risk_tier.value}` "
                        f"(Base: `{req.risk_result.base_risk.value}`)"
                        f"{escalation_line}\n"
                        f"*Description:* {req.risk_result.tool_description}"
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Validated Arguments:*\n```{args_pretty}```",
                },
            },
            {
                "type": "actions",
                "block_id": f"hitl_actions_{req.approval_id}",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Approve"},
                        "style": "primary",
                        "action_id": "hitl_approve",
                        "value": req.approval_id,
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Reject"},
                        "style": "danger",
                        "action_id": "hitl_reject",
                        "value": req.approval_id,
                    },
                ],
            },
        ]

    async def send_approval_request(self, req: "ApprovalRequest") -> bool:
        """Post the interactive approval message to Slack. Returns True on success."""
        if not self.is_configured:
            logger.warning("Slack notifier is not configured; skipping Slack dispatch.")
            return False

        blocks = self.build_blocks(req)
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://slack.com/api/chat.postMessage",
                headers={
                    "Authorization": f"Bearer {self._token}",
                    "Content-Type": "application/json",
                },
                json={
                    "channel": self._channel,
                    "text": f"Approval required for {req.tool_name} ({req.risk_result.risk_tier.value})",
                    "blocks": blocks,
                },
            )
            data = resp.json()
            if not data.get("ok"):
                logger.error("Slack API chat.postMessage failed: %s", data.get("error"))
                return False
            return True

    def verify_signature(self, timestamp: str, signature: str, body: bytes) -> bool:
        """Verify Slack webhook authenticity using HMAC-SHA256 signing secret."""
        if not self._signing_secret:
            return False
        try:
            if abs(time.time() - float(timestamp)) > 300:
                return False
        except ValueError:
            return False

        basestring = f"v0:{timestamp}:{body.decode('utf-8')}".encode("utf-8")
        digest = hmac.new(
            self._signing_secret.encode("utf-8"), basestring, hashlib.sha256
        ).hexdigest()
        expected = f"v0={digest}"
        return hmac.compare_digest(expected, signature)
