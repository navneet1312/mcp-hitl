"""
Real PostgreSQL & Redis Integration Tests
==========================================
Runs automatically in CI (and locally when TEST_AUDIT_DATABASE_URL,
TEST_TARGET_DATABASE_URL, and TEST_REDIS_URL are set).
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from src.adapters.database_adapter import DatabaseAdapter, DryRunError
from src.audit.logger import AuditLogger
from src.hitl.approval_manager import ApprovalManager, ApprovalState
from src.hitl.state_store import ApprovalStateStore
from src.risk.classifier import RiskClassifier

PG_TARGET_URL = os.getenv("TEST_TARGET_DATABASE_URL", "")
PG_AUDIT_URL = os.getenv("TEST_AUDIT_DATABASE_URL", "")
REDIS_URL = os.getenv("TEST_REDIS_URL", "")


@pytest.mark.skipif(not (PG_TARGET_URL and PG_AUDIT_URL), reason="Real PostgreSQL test URLs not configured")
class TestRealPostgresIntegration:
    async def test_postgres_separate_ro_rw_pools_limit_and_dry_run(self):
        db = DatabaseAdapter(database_url=PG_TARGET_URL)
        await db._ensure_initialized()

        # Insert 5 rows via write pool
        for i in range(5):
            await db.execute_write(f"INSERT INTO notes (title, content) VALUES ('pg_{i}', 'row')")

        # Read pool enforces read-only transaction setting
        with pytest.raises(RuntimeError):
            await db.execute_select("INSERT INTO notes (title) VALUES ('blocked')")

        # SQL-level LIMIT returns exactly max_rows and accurate truncated flag
        limited = await db.execute_select("SELECT id, title FROM notes ORDER BY id", max_rows=3)
        assert limited["row_count"] == 3
        assert limited["truncated"] is True

        # Dry-run measures exact rows without mutating
        before = await db.execute_select("SELECT COUNT(*) AS c FROM notes", max_rows=1)
        total_before = before["rows"][0][0]
        count, uncertain = await db.estimate_affected_rows("DELETE FROM notes WHERE title LIKE 'pg_%'")
        assert uncertain is False
        assert count >= 5
        after = await db.execute_select("SELECT COUNT(*) AS c FROM notes", max_rows=1)
        assert after["rows"][0][0] == total_before

        # Invalid query fails closed
        with pytest.raises(DryRunError):
            await db.estimate_affected_rows("DELETE FROM nonexistent_pg_table")

        await db.close()

    async def test_postgres_concurrent_audit_writes_preserve_hmac_chain(self):
        logger = AuditLogger(
            database_url=PG_AUDIT_URL,
            hmac_secret="ci-pg-hmac-secret",
            require_hmac_secret=True,
        )
        await logger.initialize()

        # Clear any prior test rows cleanly via direct pool only for isolated test start
        assert logger._pg_pool is not None
        async with logger._pg_pool.acquire() as conn:
            await conn.execute("TRUNCATE TABLE audit_log RESTART IDENTITY")

        await asyncio.gather(
            *[
                logger.log(
                    tool_name="database_select",
                    arguments={"worker_idx": i, "token": "secret"},
                    base_risk="LOW",
                    final_risk="LOW",
                    escalation_reason=None,
                    approval_state="AUTO_APPROVED",
                    result_status="SUCCESS",
                    result_summary="OK",
                    latency_ms=10 + i,
                )
                for i in range(20)
            ]
        )

        integrity = await logger.verify_integrity()
        assert integrity["valid"] is True
        assert integrity["checked_rows"] == 20
        await logger.close()


@pytest.mark.skipif(not REDIS_URL, reason="Real Redis URL not configured")
class TestRealRedisMultiWorkerIntegration:
    async def test_two_workers_worker_b_approves_worker_a_paused_call(self):
        """
        Proves multi-worker HITL coordination:
          - Worker A suspends a HIGH-risk call and writes PENDING state to Redis.
          - Worker B (separate instance, empty local _requests) lists pending
            requests from Redis and resolves it, unblocking Worker A via Pub/Sub.
        """
        worker_a = ApprovalManager(
            RiskClassifier(),
            timeout_seconds=10,
            mode="web",
            state_store=ApprovalStateStore(redis_url=REDIS_URL),
        )
        worker_b = ApprovalManager(
            RiskClassifier(),
            timeout_seconds=10,
            mode="web",
            state_store=ApprovalStateStore(redis_url=REDIS_URL),
        )

        try:
            task_a = asyncio.create_task(
                worker_a.evaluate(
                    "aws_terminate_ec2_instance",
                    {"instance_id": "i-0123456789abcdef0", "environment": "production"},
                )
            )

            # Poll Worker B's view of Redis until Worker A's pending request appears
            aid = None
            for _ in range(30):
                pending_b = await worker_b.list_pending_dicts()
                if pending_b:
                    aid = pending_b[0]["approval_id"]
                    break
                await asyncio.sleep(0.05)

            assert aid is not None
            assert aid not in worker_b._requests  # Confirm Worker B does not own it locally

            resolved = await worker_b.resolve(
                aid,
                approved=True,
                reason="Approved from Worker B",
                approver_id="worker_b_operator",
            )
            assert resolved is True

            state, reason, _, returned_id = await task_a
            assert returned_id == aid
            assert state == ApprovalState.APPROVED
            assert reason == "Approved from Worker B"
            assert worker_a._requests[aid].approver_id == "worker_b_operator"

            # Verify Redis pending set is cleared
            remaining = [p for p in await worker_b.list_pending_dicts() if p["approval_id"] == aid]
            assert remaining == []
        finally:
            await worker_a.close()
            await worker_b.close()
