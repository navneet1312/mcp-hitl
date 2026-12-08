"""
Database MCP Tools
==================
Tools:
  - database_select      [LOW, escalates to HIGH on production or >500 rows]
  - database_write       [MODERATE, escalates to HIGH on production or >10 rows (verified by dry-run)]
  - database_list_tables [LOW]
"""

from __future__ import annotations

from pydantic import ValidationError

from src.adapters.database_adapter import DatabaseAdapter
from src.adapters.pipeline import run_governed_tool
from src.validation.schemas import DatabaseSelectInput, DatabaseWriteInput

_adapter: DatabaseAdapter | None = None


def _get_adapter() -> DatabaseAdapter:
    global _adapter
    if _adapter is None:
        _adapter = DatabaseAdapter()
    return _adapter


def register(mcp) -> None:
    @mcp.tool(
        description=(
            "[LOW RISK] Execute a read-only SELECT query. "
            "Escalates to HIGH if targeting production or requesting >500 rows."
        )
    )
    async def database_select(
        query: str,
        environment: str = "development",
        max_rows: int = 100,
    ) -> dict:
        try:
            validated = DatabaseSelectInput(
                query=query, environment=environment, max_rows=max_rows
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        return await run_governed_tool(
            mcp=mcp,
            tool_name="database_select",
            arguments=validated.model_dump(),
            execute_fn=lambda: _get_adapter().execute_select(
                validated.query, validated.max_rows
            ),
        )

    @mcp.tool(
        description=(
            "[MODERATE/HIGH RISK] Execute an INSERT, UPDATE, or DELETE query. "
            "Server performs a rollback dry-run to measure affected rows and escalates to HIGH "
            "when >10 rows are impacted or environment='production'."
        )
    )
    async def database_write(
        query: str,
        environment: str = "development",
        affected_rows_estimate: int = 1,
    ) -> dict:
        try:
            validated = DatabaseWriteInput(
                query=query,
                environment=environment,
                affected_rows_estimate=affected_rows_estimate,
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        adapter = _get_adapter()
        # Server-side dry-run prevents agent from under-reporting affected rows
        dry_run_rows = await adapter.estimate_affected_rows(validated.query)
        args = validated.model_dump()
        args["dry_run_affected_rows"] = dry_run_rows
        args["affected_rows_estimate"] = max(validated.affected_rows_estimate, dry_run_rows)

        return await run_governed_tool(
            mcp=mcp,
            tool_name="database_write",
            arguments=args,
            execute_fn=lambda: adapter.execute_write(validated.query),
        )

    @mcp.tool(description="[LOW RISK] List all user tables in the database.")
    async def database_list_tables() -> dict:
        return await run_governed_tool(
            mcp=mcp,
            tool_name="database_list_tables",
            arguments={},
            execute_fn=lambda: _get_adapter().list_tables(),
        )
