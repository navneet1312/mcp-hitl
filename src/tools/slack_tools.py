"""
Slack MCP Tools
===============
Tools:
  - slack_list_channels [LOW]
  - slack_post_message  [MODERATE, escalates to HIGH for #general / announcements]
"""

from __future__ import annotations

from pydantic import ValidationError

from src.adapters.pipeline import run_governed_tool
from src.adapters.slack_adapter import SlackAdapter
from src.validation.schemas import SlackListChannelsInput, SlackPostMessageInput

_adapter: SlackAdapter | None = None


def _get_adapter() -> SlackAdapter:
    global _adapter
    if _adapter is None:
        _adapter = SlackAdapter()
    return _adapter


def register(mcp) -> None:
    """Register Slack tools with FastMCP."""

    @mcp.tool(description="[LOW RISK] List Slack workspace channels.")
    async def slack_list_channels(
        limit: int = 50, types: str = "public_channel"
    ) -> dict:
        try:
            validated = SlackListChannelsInput(limit=limit, types=types)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="slack_list_channels",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().list_channels(validated.limit, validated.types),
        )

    @mcp.tool(
        description=(
            "[MODERATE/HIGH RISK] Post a message to a Slack channel. "
            "Escalates to HIGH for #general or announcement channels. Requires human approval."
        )
    )
    async def slack_post_message(
        channel: str, text: str, is_announcement: bool = False
    ) -> dict:
        try:
            validated = SlackPostMessageInput(
                channel=channel, text=text, is_announcement=is_announcement
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="slack_post_message",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().post_message(
                validated.channel, validated.text
            ),
        )
