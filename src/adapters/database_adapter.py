"""
Database Adapter (Target Business DB — SQLite + PostgreSQL Dual-Backend)
========================================================================
Strictly separated from the Audit DB (`AUDIT_DATABASE_URL` / `AUDIT_SQLITE_DB_PATH`):
  - Uses `TARGET_DATABASE_URL` (or `DATABASE_URL`) for PostgreSQL with
    SEPARATE read-only (`default_transaction_read_only=on`) and read-write pools.
  - Uses `TARGET_SQLITE_DB_PATH` (default `./data/target_business.db`) for SQLite.

Security controls:
  - `estimate_affected_rows()` runs inside a rolled-back transaction and FAILS CLOSED:
    raises `DryRunError` on DB failures, or escalates (>10 rows) when count is uncertain.
  - `execute_select()` pushes `LIMIT` directly into SQL (`SELECT * FROM (...) LIMIT N+1`)
    so large Postgres tables are never materialized unbounded in Python memory.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import aiosqlite
import asyncpg

_DEFAULT_BUSINESS_DB_PATH = "./data/target_business.db"


class DryRunError(RuntimeError):
    """Raised when a write dry-run fails so execution fails closed."""


class DatabaseAdapter:
    def __init__(self, db_path: str | None = None, database_url: str | None = None):
        raw_url = (
            database_url
            if database_url is not None
            else (os.getenv("TARGET_DATABASE_URL") or os.getenv("DATABASE_URL", ""))
        )
        self._pg_url = raw_url if raw_url.startswith(("postgres://", "postgresql://")) else None
        resolved = db_path or os.getenv("TARGET_SQLITE_DB_PATH", _DEFAULT_BUSINESS_DB_PATH)
        self._path = Path(resolved)
        if not self._pg_url:
            self._path.parent.mkdir(parents=True, exist_ok=True)

        self._initialized = False
        self._pg_read_pool: asyncpg.Pool | None = None
        self._pg_write_pool: asyncpg.Pool | None = None

    @property
    def backend(self) -> str:
        return "postgresql" if self._pg_url else "sqlite"

    async def _ensure_initialized(self) -> None:
        if self._initialized:
            return

        if self._pg_url:
            self._pg_read_pool = await asyncpg.create_pool(
                dsn=self._pg_url,
                min_size=1,
                max_size=5,
                server_settings={"default_transaction_read_only": "on"},
            )
            self._pg_write_pool = await asyncpg.create_pool(
                dsn=self._pg_url,
                min_size=1,
                max_size=5,
            )
            async with self._pg_write_pool.acquire() as conn:
                await conn.execute("""
                    CREATE TABLE IF NOT EXISTS notes (
                        id         SERIAL PRIMARY KEY,
                        title      TEXT NOT NULL,
                        content    TEXT,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)
                count = await conn.fetchval("SELECT COUNT(*) FROM notes")
                if count == 0:
                    await conn.execute(
                        "INSERT INTO notes (title, content) VALUES ($1, $2)",
                        "Welcome",
                        "This is a demo note created by the HITL MCP server.",
                    )
        else:
            async with aiosqlite.connect(str(self._path)) as db:
                await db.execute("""
                    CREATE TABLE IF NOT EXISTS notes (
                        id         INTEGER PRIMARY KEY AUTOINCREMENT,
                        title      TEXT NOT NULL,
                        content    TEXT,
                        created_at TEXT DEFAULT (datetime('now'))
                    )
                """)
                async with db.execute("SELECT COUNT(*) FROM notes") as cur:
                    count = (await cur.fetchone())[0]
                if count == 0:
                    await db.execute(
                        "INSERT INTO notes (title, content) VALUES (?, ?)",
                        ("Welcome", "This is a demo note created by the HITL MCP server."),
                    )
                await db.commit()

        self._initialized = True

    async def estimate_affected_rows(self, query: str) -> tuple[int, bool]:
        """
        Fail-closed server-side dry-run: executes inside a transaction and rolls back.

        Returns:
            (affected_rows, uncertain_count)
        Raises:
            DryRunError if the dry-run fails (e.g. invalid table, syntax, constraint error).
        """
        await self._ensure_initialized()
        if self._pg_url:
            assert self._pg_write_pool is not None
            async with self._pg_write_pool.acquire() as conn:
                tx = conn.transaction()
                await tx.start()
                try:
                    status = await conn.execute(query)
                    parts = status.split()
                    if parts and parts[-1].isdigit():
                        return int(parts[-1]), False
                    # Driver did not report exact count -> fail closed by escalating
                    return 10001, True
                except Exception as exc:
                    raise DryRunError(f"PostgreSQL dry-run rejected query: {exc}") from exc
                finally:
                    await tx.rollback()

        async with aiosqlite.connect(str(self._path)) as db:
            try:
                await db.execute("BEGIN")
                cursor = await db.execute(query)
                rowcount = cursor.rowcount
                await db.rollback()
                if rowcount is None or rowcount < 0:
                    # Unknown row count -> fail closed by escalating above bulk threshold
                    return 10001, True
                return rowcount, False
            except Exception as exc:
                await db.rollback()
                raise DryRunError(f"SQLite dry-run rejected query: {exc}") from exc

    async def execute_select(self, query: str, max_rows: int = 100) -> dict[str, Any]:
        """Execute a read-only SELECT with SQL-level LIMIT (max_rows + 1) pushdown."""
        await self._ensure_initialized()
        clean_sql = query.strip().rstrip(";").strip()
        bounded_limit = int(max_rows) + 1
        bounded_sql = f"SELECT * FROM ({clean_sql}) AS _hitl_bounded LIMIT {bounded_limit}"

        if self._pg_url:
            assert self._pg_read_pool is not None
            async with self._pg_read_pool.acquire() as conn:
                try:
                    rows = await conn.fetch(bounded_sql)
                    truncated = len(rows) > max_rows
                    sliced = rows[:max_rows]
                    cols = list(sliced[0].keys()) if sliced else []
                    return {
                        "columns": cols,
                        "rows": [list(r.values()) for r in sliced],
                        "row_count": len(sliced),
                        "truncated": truncated,
                    }
                except Exception as e:
                    raise RuntimeError(f"SELECT failed: {e}") from e

        async with aiosqlite.connect(str(self._path)) as db:
            await db.execute("PRAGMA query_only = ON")
            try:
                async with db.execute(bounded_sql) as cursor:
                    cols = [d[0] for d in cursor.description] if cursor.description else []
                    rows = await cursor.fetchall()
                    truncated = len(rows) > max_rows
                    sliced = rows[:max_rows]
                    return {
                        "columns": cols,
                        "rows": [list(r) for r in sliced],
                        "row_count": len(sliced),
                        "truncated": truncated,
                    }
            except Exception as e:
                raise RuntimeError(f"SELECT failed: {e}") from e

    async def execute_write(self, query: str) -> dict[str, Any]:
        await self._ensure_initialized()
        if self._pg_url:
            assert self._pg_write_pool is not None
            async with self._pg_write_pool.acquire() as conn:
                try:
                    status = await conn.execute(query)
                    parts = status.split()
                    count = int(parts[-1]) if parts and parts[-1].isdigit() else 0
                    return {"rows_affected": count, "status": status}
                except Exception as e:
                    raise RuntimeError(f"Write failed: {e}") from e

        async with aiosqlite.connect(str(self._path)) as db:
            try:
                cursor = await db.execute(query)
                await db.commit()
                return {
                    "rows_affected": cursor.rowcount,
                    "last_insert_id": cursor.lastrowid,
                }
            except Exception as e:
                raise RuntimeError(f"Write failed: {e}") from e

    async def list_tables(self) -> list[str]:
        await self._ensure_initialized()
        if self._pg_url:
            assert self._pg_read_pool is not None
            async with self._pg_read_pool.acquire() as conn:
                rows = await conn.fetch(
                    "SELECT tablename FROM pg_tables "
                    "WHERE schemaname = 'public' AND tablename != 'audit_log' "
                    "ORDER BY tablename"
                )
                return [r["tablename"] for r in rows]

        async with aiosqlite.connect(str(self._path)) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name != 'audit_log'"
            ) as cursor:
                rows = await cursor.fetchall()
        return [r[0] for r in rows]

    async def close(self) -> None:
        if self._pg_read_pool is not None:
            await self._pg_read_pool.close()
            self._pg_read_pool = None
        if self._pg_write_pool is not None:
            await self._pg_write_pool.close()
            self._pg_write_pool = None
