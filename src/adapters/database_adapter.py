"""
Database Adapter (SQLite + PostgreSQL Dual-Backend)
====================================================
Supports:
  - SQLite via aiosqlite (default, zero-config local dev)
  - PostgreSQL via asyncpg (when DATABASE_URL=postgresql://... is set),
    maintaining SEPARATE read-only and read-write connection pools.

Includes server-side transactional dry-run row estimation so AI agents
cannot bypass the >10-row HIGH-risk escalation rule by under-reporting
`affected_rows_estimate`.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import aiosqlite
import asyncpg

_DEFAULT_DB_PATH = "./data/hitl_audit.db"


class DatabaseAdapter:
    def __init__(self, db_path: str | None = None, database_url: str | None = None):
        raw_url = database_url if database_url is not None else os.getenv("DATABASE_URL", "")
        self._pg_url = raw_url if raw_url.startswith(("postgres://", "postgresql://")) else None
        resolved = db_path or os.getenv("SQLITE_DB_PATH", _DEFAULT_DB_PATH)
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

    async def estimate_affected_rows(self, query: str) -> int:
        """
        Server-side dry-run: execute the write inside a transaction and immediately
        ROLLBACK to measure actual affected rows without mutating persisted state.
        """
        await self._ensure_initialized()
        if self._pg_url:
            assert self._pg_write_pool is not None
            async with self._pg_write_pool.acquire() as conn:
                tx = conn.transaction()
                await tx.start()
                try:
                    status = await conn.execute(query)
                    # asyncpg returns e.g. 'DELETE 15' or 'INSERT 0 1'
                    parts = status.split()
                    count = int(parts[-1]) if parts and parts[-1].isdigit() else 1
                    return max(count, 1)
                except Exception:
                    return 1
                finally:
                    await tx.rollback()
        else:
            async with aiosqlite.connect(str(self._path)) as db:
                try:
                    await db.execute("BEGIN")
                    cursor = await db.execute(query)
                    count = cursor.rowcount if cursor.rowcount and cursor.rowcount > 0 else 1
                    await db.rollback()
                    return count
                except Exception:
                    await db.rollback()
                    return 1

    async def execute_select(self, query: str, max_rows: int = 100) -> dict[str, Any]:
        await self._ensure_initialized()
        if self._pg_url:
            assert self._pg_read_pool is not None
            async with self._pg_read_pool.acquire() as conn:
                try:
                    rows = await conn.fetch(query)
                    sliced = rows[:max_rows]
                    cols = list(sliced[0].keys()) if sliced else []
                    return {
                        "columns": cols,
                        "rows": [list(r.values()) for r in sliced],
                        "row_count": len(sliced),
                        "truncated": len(rows) > max_rows,
                    }
                except Exception as e:
                    raise RuntimeError(f"SELECT failed: {e}") from e

        async with aiosqlite.connect(str(self._path)) as db:
            await db.execute("PRAGMA query_only = ON")
            try:
                async with db.execute(query) as cursor:
                    cols = [d[0] for d in cursor.description] if cursor.description else []
                    rows = await cursor.fetchmany(max_rows)
                    return {
                        "columns": cols,
                        "rows": [list(r) for r in rows],
                        "row_count": len(rows),
                        "truncated": len(rows) == max_rows,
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
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
                )
                return [r["tablename"] for r in rows]

        async with aiosqlite.connect(str(self._path)) as db:
            async with db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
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
