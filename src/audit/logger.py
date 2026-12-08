"""
Audit Logger (Stage 6: Tamper-Evident Compliance)
==================================================
Strictly isolated from the business DB (`AUDIT_DATABASE_URL` / `AUDIT_SQLITE_DB_PATH`).

Features:
  - Recursive secret redaction (tokens, passwords, API keys, etc.)
  - Keyed HMAC-SHA256 hash chaining (`prev_hash` -> `entry_hash`) using server secret
    `AUDIT_HMAC_SECRET` (fail-closed in production if unset)
  - Concurrency-safe linearizable inserts via `asyncio.Lock` + SQLite `BEGIN IMMEDIATE`
    or PostgreSQL `pg_advisory_xact_lock` inside a transaction
  - `verify_integrity()` to detect post-hoc edits, forged hashes, or deleted rows
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite
import asyncpg

logger = logging.getLogger("mcp-hitl.audit")

_DEFAULT_AUDIT_DB_PATH = "./data/hitl_audit.db"
_REDACT_KEYS = {"password", "token", "secret", "api_key", "apikey", "auth", "credential", "authorization"}
_GENESIS_HASH = "GENESIS"
_DEV_FALLBACK_HMAC_KEY = "dev-insecure-audit-hmac-key-set-AUDIT_HMAC_SECRET"
_PG_AUDIT_LOCK_ID = 918273645


def _compute_entry_hmac(
    *,
    secret: bytes,
    prev_hash: str,
    request_id: str,
    timestamp: str,
    tool_name: str,
    arguments_json: str,
    base_risk: str,
    final_risk: str,
    approval_state: str,
    result_status: str,
) -> str:
    payload = "|".join([
        prev_hash,
        request_id,
        timestamp,
        tool_name,
        arguments_json,
        base_risk,
        final_risk,
        approval_state,
        result_status,
    ])
    return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()


class AuditLogger:
    def __init__(
        self,
        db_path: str | None = None,
        database_url: str | None = None,
        hmac_secret: str | None = None,
        require_hmac_secret: bool | None = None,
    ):
        raw_url = (
            database_url
            if database_url is not None
            else (os.getenv("AUDIT_DATABASE_URL") or os.getenv("DATABASE_URL", ""))
        )
        self._pg_url = raw_url if raw_url.startswith(("postgres://", "postgresql://")) else None
        resolved = db_path or os.getenv("AUDIT_SQLITE_DB_PATH") or os.getenv("SQLITE_DB_PATH", _DEFAULT_AUDIT_DB_PATH)
        self._db_path = Path(resolved)
        if not self._pg_url:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        strict = (
            require_hmac_secret
            if require_hmac_secret is not None
            else os.getenv("SERVER_ENVIRONMENT", "development").lower() == "production"
        )
        raw_secret = hmac_secret if hmac_secret is not None else os.getenv("AUDIT_HMAC_SECRET", "").strip()
        if not raw_secret or "your_" in raw_secret:
            if strict:
                raise EnvironmentError(
                    "AUDIT_HMAC_SECRET must be set to a strong secret when SERVER_ENVIRONMENT=production."
                )
            logger.warning(
                "AUDIT_HMAC_SECRET is not set; using development fallback HMAC key. "
                "Set AUDIT_HMAC_SECRET in production."
            )
            raw_secret = _DEV_FALLBACK_HMAC_KEY

        self._hmac_secret = raw_secret.encode("utf-8")
        self._write_lock = asyncio.Lock()
        self._db: aiosqlite.Connection | None = None
        self._pg_pool: asyncpg.Pool | None = None

    @property
    def is_initialized(self) -> bool:
        return self._pg_pool is not None or self._db is not None

    async def initialize(self) -> None:
        """Create the audit_log table and indexes if they do not exist."""
        if self.is_initialized:
            return

        if self._pg_url:
            self._pg_pool = await asyncpg.create_pool(dsn=self._pg_url, min_size=1, max_size=5)
            async with self._pg_pool.acquire() as conn:
                await conn.execute("""
                    CREATE TABLE IF NOT EXISTS audit_log (
                        id                SERIAL PRIMARY KEY,
                        request_id        TEXT NOT NULL UNIQUE,
                        approval_id       TEXT,
                        timestamp         TEXT NOT NULL,
                        tool_name         TEXT NOT NULL,
                        arguments_json    TEXT NOT NULL,
                        base_risk         TEXT NOT NULL,
                        final_risk        TEXT NOT NULL,
                        escalation_reason TEXT,
                        approval_state    TEXT NOT NULL,
                        approver_id       TEXT,
                        result_status     TEXT NOT NULL,
                        result_summary    TEXT,
                        latency_ms        INTEGER NOT NULL,
                        prev_hash         TEXT NOT NULL,
                        entry_hash        TEXT NOT NULL
                    )
                """)
                await conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log (timestamp DESC)")
                await conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_tool_name ON audit_log (tool_name)")
                await conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_final_risk ON audit_log (final_risk)")
            return

        self._db = await aiosqlite.connect(str(self._db_path), timeout=30.0)
        await self._db.execute("PRAGMA journal_mode = WAL")
        await self._db.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id        TEXT NOT NULL,
                approval_id       TEXT,
                timestamp         TEXT NOT NULL,
                tool_name         TEXT NOT NULL,
                arguments_json    TEXT NOT NULL,
                base_risk         TEXT NOT NULL,
                final_risk        TEXT NOT NULL,
                escalation_reason TEXT,
                approval_state    TEXT NOT NULL,
                approver_id       TEXT,
                result_status     TEXT,
                result_summary    TEXT,
                latency_ms        INTEGER,
                prev_hash         TEXT,
                entry_hash        TEXT
            )
        """)
        async with self._db.execute("PRAGMA table_info(audit_log)") as cursor:
            cols = {row[1] for row in await cursor.fetchall()}
        for col, ctype in (("approval_id", "TEXT"), ("prev_hash", "TEXT"), ("entry_hash", "TEXT")):
            if col not in cols:
                await self._db.execute(f"ALTER TABLE audit_log ADD COLUMN {col} {ctype}")

        await self._db.execute("CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log (timestamp DESC)")
        await self._db.execute("CREATE INDEX IF NOT EXISTS idx_audit_tool_name ON audit_log (tool_name)")
        await self._db.execute("CREATE INDEX IF NOT EXISTS idx_audit_final_risk ON audit_log (final_risk)")
        await self._db.commit()

    async def log(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any],
        base_risk: str,
        final_risk: str,
        escalation_reason: str | None,
        approval_state: str,
        approver_id: str | None = None,
        approval_id: str | None = None,
        result_status: str,
        result_summary: str,
        latency_ms: int,
    ) -> str:
        """Insert one lock-serialized, HMAC-SHA256 hash-chained audit record."""
        if not self.is_initialized:
            await self.initialize()

        request_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        arguments_json = json.dumps(_redact(arguments), sort_keys=True)

        async with self._write_lock:
            if self._pg_pool is not None:
                async with self._pg_pool.acquire() as conn:
                    async with conn.transaction():
                        await conn.execute("SELECT pg_advisory_xact_lock($1)", _PG_AUDIT_LOCK_ID)
                        prev_hash = (
                            await conn.fetchval("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
                            or _GENESIS_HASH
                        )
                        entry_hash = _compute_entry_hmac(
                            secret=self._hmac_secret,
                            prev_hash=prev_hash,
                            request_id=request_id,
                            timestamp=timestamp,
                            tool_name=tool_name,
                            arguments_json=arguments_json,
                            base_risk=base_risk,
                            final_risk=final_risk,
                            approval_state=approval_state,
                            result_status=result_status,
                        )
                        await conn.execute(
                            """
                            INSERT INTO audit_log (
                                request_id, approval_id, timestamp, tool_name, arguments_json,
                                base_risk, final_risk, escalation_reason,
                                approval_state, approver_id,
                                result_status, result_summary, latency_ms,
                                prev_hash, entry_hash
                            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
                            """,
                            request_id, approval_id, timestamp, tool_name, arguments_json,
                            base_risk, final_risk, escalation_reason,
                            approval_state, approver_id,
                            result_status, result_summary, latency_ms,
                            prev_hash, entry_hash,
                        )
                return request_id

            assert self._db is not None
            await self._db.execute("BEGIN IMMEDIATE")
            try:
                async with self._db.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1") as cur:
                    row = await cur.fetchone()
                prev_hash = row[0] if row and row[0] else _GENESIS_HASH
                entry_hash = _compute_entry_hmac(
                    secret=self._hmac_secret,
                    prev_hash=prev_hash,
                    request_id=request_id,
                    timestamp=timestamp,
                    tool_name=tool_name,
                    arguments_json=arguments_json,
                    base_risk=base_risk,
                    final_risk=final_risk,
                    approval_state=approval_state,
                    result_status=result_status,
                )
                await self._db.execute(
                    """
                    INSERT INTO audit_log (
                        request_id, approval_id, timestamp, tool_name, arguments_json,
                        base_risk, final_risk, escalation_reason,
                        approval_state, approver_id,
                        result_status, result_summary, latency_ms,
                        prev_hash, entry_hash
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        request_id, approval_id, timestamp, tool_name, arguments_json,
                        base_risk, final_risk, escalation_reason,
                        approval_state, approver_id,
                        result_status, result_summary, latency_ms,
                        prev_hash, entry_hash,
                    ),
                )
                await self._db.commit()
            except BaseException:
                await self._db.rollback()
                raise
            return request_id

    async def verify_integrity(self) -> dict[str, Any]:
        """Recompute the keyed HMAC-SHA256 hash chain across all rows to detect tampering."""
        if not self.is_initialized:
            await self.initialize()

        sql = (
            "SELECT id, request_id, timestamp, tool_name, arguments_json, base_risk, "
            "final_risk, approval_state, result_status, prev_hash, entry_hash "
            "FROM audit_log ORDER BY id ASC"
        )
        if self._pg_pool is not None:
            async with self._pg_pool.acquire() as conn:
                rows = [dict(r) for r in await conn.fetch(sql)]
        else:
            assert self._db is not None
            async with self._db.execute(sql) as cursor:
                cols = [d[0] for d in cursor.description]
                rows = [dict(zip(cols, r)) for r in await cursor.fetchall()]

        expected_prev = _GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            if row["prev_hash"] != expected_prev:
                return {"valid": False, "checked_rows": idx, "broken_at_id": row["id"], "reason": "prev_hash mismatch"}
            recomputed = _compute_entry_hmac(
                secret=self._hmac_secret,
                prev_hash=row["prev_hash"],
                request_id=row["request_id"],
                timestamp=row["timestamp"],
                tool_name=row["tool_name"],
                arguments_json=row["arguments_json"],
                base_risk=row["base_risk"],
                final_risk=row["final_risk"],
                approval_state=row["approval_state"],
                result_status=row["result_status"],
            )
            if not hmac.compare_digest(row["entry_hash"] or "", recomputed):
                return {"valid": False, "checked_rows": idx, "broken_at_id": row["id"], "reason": "entry_hash mismatch"}
            expected_prev = row["entry_hash"]

        return {"valid": True, "checked_rows": len(rows), "latest_hash": expected_prev}

    async def recent(
        self,
        limit: int = 50,
        risk_tier: str | None = None,
        approval_state: str | None = None,
        tool_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query recent audit records with optional filters."""
        if not self.is_initialized:
            await self.initialize()

        clauses: list[str] = []
        params: list[Any] = []
        idx = 1

        def _ph() -> str:
            nonlocal idx
            if self._pg_pool is not None:
                s = f"${idx}"
                idx += 1
                return s
            return "?"

        if risk_tier:
            clauses.append(f"final_risk = {_ph()}")
            params.append(risk_tier.upper())
        if approval_state:
            clauses.append(f"approval_state = {_ph()}")
            params.append(approval_state.upper())
        if tool_name:
            clauses.append(f"tool_name LIKE {_ph()}")
            params.append(f"%{tool_name}%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_log {where_sql} ORDER BY id DESC LIMIT {_ph()}"
        params.append(limit)

        if self._pg_pool is not None:
            async with self._pg_pool.acquire() as conn:
                return [dict(r) for r in await conn.fetch(sql, *params)]

        assert self._db is not None
        async with self._db.execute(sql, params) as cursor:
            cols = [d[0] for d in cursor.description]
            rows = await cursor.fetchall()
        return [dict(zip(cols, row)) for row in rows]

    async def stats(self) -> dict[str, Any]:
        """Aggregate summary statistics for the audit dashboard & Prometheus metrics."""
        if not self.is_initialized:
            await self.initialize()

        sql = """
            SELECT
                COUNT(*) AS total_calls,
                SUM(CASE WHEN approval_state = 'AUTO_APPROVED' THEN 1 ELSE 0 END) AS auto_approved,
                SUM(CASE WHEN approval_state = 'APPROVED' THEN 1 ELSE 0 END) AS human_approved,
                SUM(CASE WHEN approval_state = 'REJECTED' THEN 1 ELSE 0 END) AS rejected,
                SUM(CASE WHEN approval_state = 'EXPIRED' THEN 1 ELSE 0 END) AS expired,
                SUM(CASE WHEN final_risk = 'HIGH' THEN 1 ELSE 0 END) AS high_risk,
                SUM(CASE WHEN final_risk = 'MODERATE' THEN 1 ELSE 0 END) AS moderate_risk,
                SUM(CASE WHEN final_risk = 'LOW' THEN 1 ELSE 0 END) AS low_risk,
                COALESCE(ROUND(AVG(latency_ms)), 0) AS avg_latency_ms
            FROM audit_log
        """
        if self._pg_pool is not None:
            async with self._pg_pool.acquire() as conn:
                row = await conn.fetchrow(sql)
                result = dict(row) if row else {}
        else:
            assert self._db is not None
            async with self._db.execute(sql) as cursor:
                row = await cursor.fetchone()
                cols = [d[0] for d in cursor.description]
            result = dict(zip(cols, row))

        return {k: (int(v) if v is not None else 0) for k, v in result.items()}

    async def close(self) -> None:
        if self._db is not None:
            await self._db.close()
            self._db = None
        if self._pg_pool is not None:
            await self._pg_pool.close()
            self._pg_pool = None


def _redact(value: Any) -> Any:
    """Recursively redact sensitive keys in dicts and lists."""
    if isinstance(value, dict):
        return {
            k: "***REDACTED***" if any(s in k.lower() for s in _REDACT_KEYS) else _redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value
