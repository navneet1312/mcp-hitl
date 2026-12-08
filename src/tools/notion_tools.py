"""
Notion MCP Tools
================
Tools:
  - notion_read_page    [LOW]
  - notion_append_block [MODERATE]
"""

from __future__ import annotations

from pydantic import ValidationError

from src.adapters.notion_adapter import NotionAdapter
from src.adapters.pipeline import run_governed_tool
from src.validation.schemas import NotionAppendBlockInput, NotionReadPageInput

_adapter: NotionAdapter | None = None


def _get_adapter() -> NotionAdapter:
    global _adapter
    if _adapter is None:
        _adapter = NotionAdapter()
    return _adapter


def register(mcp) -> None:
    """Register Notion tools with FastMCP."""

    @mcp.tool(description="[LOW RISK] Read a Notion knowledge-base page and its text blocks.")
    async def notion_read_page(page_id: str) -> dict:
        try:
            validated = NotionReadPageInput(page_id=page_id)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="notion_read_page",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().read_page(validated.page_id),
        )

    @mcp.tool(
        description="[MODERATE RISK] Append a structured note/block to a Notion page. Requires human approval."
    )
    async def notion_append_block(page_id: str, text: str, heading: str = "") -> dict:
        try:
            validated = NotionAppendBlockInput(page_id=page_id, text=text, heading=heading)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="notion_append_block",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().append_block(
                validated.page_id, validated.text, validated.heading
            ),
        )
