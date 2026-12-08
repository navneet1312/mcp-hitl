"""
Database MCP Tools
==================
Target environment is bound strictly on the server (DATABASE_ENV / SERVER_ENVIRONMENT),
never accepted as an LLM tool parameter.

Tools:
  - database_select      [LOW, escalates to HIGH when server targets production or >500 rows]
  - database_write       [MODERATE, escalates to HIGH on production or >10 rows (dry-run verified)]
  - database_list_tables [LOW]
"""

from __future__ import annotations

from pydantic import ValidationError

from src.adapters.database_adapter import DatabaseAdapter, DryRunError
from src.adapters.pipeline import run_governed_tool
from src.validation.schemas import DatabaseSelectInput, DatabaseWriteInput

_adapter: DatabaseAdapter | None = None


def _get_adapter(mcp=None) -> DatabaseAdapter:
    global _adapter
    if mcp is not None and getattr(mcp, "database_adapter", None) is not None:
        return mcp.database_adapter
    if _adapter is None:
        _adapter = DatabaseAdapter()
    return _adapter


def _bound_env(mcp) -> str:
    getter = getattr(mcp, "get_target_environment", None)
    return getter("database") if callable(getter) else "development"


def register(mcp) -> None:
    @mcp.tool(
        description=(
            "[LOW/HIGH RISK] Execute a read-only SELECT query against the server's configured "
            "database. Automatically escalates to HIGH when bound to production or requesting >500 rows."
        )
    )
    async def database_select(
        query: str,
        max_rows: int = 100,
    ) -> dict:
        try:
            validated = DatabaseSelectInput(query=query, max_rows=max_rows)
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        args = validated.model_dump()
        args["environment"] = _bound_env(mcp)
        adapter = _get_adapter(mcp)
        return await run_governed_tool(
            mcp=mcp,
            tool_name="database_select",
            arguments=args,
            execute_fn=lambda: adapter.execute_select(
                validated.query, validated.max_rows
            ),
        )

    @mcp.tool(
        description=(
            "[MODERATE/HIGH RISK] Execute an INSERT, UPDATE, or DELETE query. "
            "Server performs a rollback dry-run to measure affected rows (failing closed on errors) "
            "and escalates to HIGH when >10 rows are impacted or server target is 'production'."
        )
    )
    async def database_write(
        query: str,
        affected_rows_estimate: int = 1,
    ) -> dict:
        try:
            validated = DatabaseWriteInput(
                query=query,
                affected_rows_estimate=affected_rows_estimate,
            )
        except ValidationError as e:
            return {"success": False, "message": f"Validation error: {e.errors()}"}

        adapter = _get_adapter(mcp)
        try:
            dry_run_rows, dry_run_uncertain = await adapter.estimate_affected_rows(validated.query)
        except DryRunError as exc:
            return {
                "success": False,
                "data": None,
                "message": f"Dry-run failed (fail-closed): {exc}",
            }

        args = validated.model_dump()
        args["environment"] = _bound_env(mcp)
        args["dry_run_affected_rows"] = dry_run_rows
        args["dry_run_uncertain"] = dry_run_uncertain
        args["affected_rows_estimate"] = max(validated.affected_rows_estimate, dry_run_rows)

        return await run_governed_tool(
            mcp=mcp,
            tool_name="database_write",
            arguments=args,
            execute_fn=lambda: adapter.execute_write(validated.query),
        )

    @mcp.tool(description="[LOW RISK] List all user tables in the target business database.")
    async def database_list_tables() -> dict:
        adapter = _get_adapter(mcp)
        return await run_governed_tool(
            mcp=mcp,
            tool_name="database_list_tables",
            arguments={"environment": _bound_env(mcp)},
            execute_fn=lambda: adapter.list_tables(),
        )
