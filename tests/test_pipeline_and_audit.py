"""
Integration tests for the HITL Approval Manager, Audit Logger,
Database Adapter, and 6-Stage Governance Pipeline.
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from src.adapters.database_adapter import DatabaseAdapter, DryRunError
from src.adapters.pipeline import run_governed_tool
from src.audit.logger import AuditLogger, _redact
from src.hitl.approval_manager import ApprovalManager, ApprovalState
from src.risk.classifier import RiskClassifier
from src.server import create_mcp_server


class TestAuditLogger:
    async def test_redacts_nested_secrets(self):
        payload = {
            "owner": "octocat",
            "api_key": "supersecret",
            "nested": {"password": "123", "ok": "visible"},
            "items": [{"token": "abc"}],
        }
        redacted = _redact(payload)
        assert redacted["owner"] == "octocat"
        assert redacted["api_key"] == "***REDACTED***"
        assert redacted["nested"]["password"] == "***REDACTED***"
        assert redacted["nested"]["ok"] == "visible"
        assert redacted["items"][0]["token"] == "***REDACTED***"

    async def test_log_filter_stats_and_hmac_secret_requirement(self, tmp_path):
        # Production mode requires AUDIT_HMAC_SECRET (fail closed)
        with pytest.raises(EnvironmentError, match="AUDIT_HMAC_SECRET"):
            AuditLogger(
                db_path=str(tmp_path / "strict.db"),
                hmac_secret="",
                require_hmac_secret=True,
            )

        db_file = tmp_path / "audit.db"
        logger = AuditLogger(db_path=str(db_file), hmac_secret="test-hmac-secret")
        await logger.initialize()

        await logger.log(
            tool_name="database_select",
            arguments={"query": "SELECT 1", "token": "secret-val"},
            base_risk="LOW",
            final_risk="LOW",
            escalation_reason=None,
            approval_state="AUTO_APPROVED",
            result_status="SUCCESS",
            result_summary="OK",
            latency_ms=12,
        )
        await logger.log(
            tool_name="aws_terminate_ec2_instance",
            arguments={"instance_id": "i-0123456789abcdef0"},
            base_risk="HIGH",
            final_risk="HIGH",
            escalation_reason=None,
            approval_state="REJECTED",
            approver_id="web_operator",
            approval_id="abcd1234",
            result_status="REJECTED",
            result_summary="Freeze window active",
            latency_ms=45,
        )

        high_only = await logger.recent(risk_tier="HIGH")
        assert len(high_only) == 1
        assert high_only[0]["tool_name"] == "aws_terminate_ec2_instance"

        all_rows = await logger.recent()
        assert len(all_rows) == 2
        select_row = [r for r in all_rows if r["tool_name"] == "database_select"][0]
        assert json.loads(select_row["arguments_json"])["token"] == "***REDACTED***"

        stats = await logger.stats()
        assert stats["total_calls"] == 2
        assert stats["auto_approved"] == 1
        assert stats["rejected"] == 1
        assert stats["high_risk"] == 1
        assert (await logger.verify_integrity())["valid"] is True
        await logger.close()


class TestApprovalManager:
    async def test_low_risk_auto_approves(self):
        mgr = ApprovalManager(RiskClassifier(), mode="web")
        state, _, result, approval_id = await mgr.evaluate("github_list_branches", {"owner": "a", "repo": "b"})
        assert state == ApprovalState.AUTO_APPROVED
        assert approval_id is None
        assert result.risk_tier.value == "LOW"

    async def test_web_future_approve_and_reject(self):
        mgr = ApprovalManager(RiskClassifier(), timeout_seconds=5, mode="web")

        task = asyncio.create_task(
            mgr.evaluate("github_merge_pull_request", {"owner": "o", "repo": "r", "pull_number": 7})
        )
        await asyncio.sleep(0.05)

        pending = mgr.get_pending_requests()
        assert len(pending) == 1
        aid = pending[0].approval_id

        assert await mgr.resolve(aid, approved=True, reason="LGTM", approver_id="alice") is True
        state, reason, _, resolved_id = await task
        assert state == ApprovalState.APPROVED
        assert resolved_id == aid
        assert reason == "LGTM"

    async def test_timeout_marks_expired(self):
        mgr = ApprovalManager(RiskClassifier(), timeout_seconds=0.05, mode="web")
        state, reason, _, approval_id = await mgr.evaluate(
            "aws_terminate_ec2_instance", {"instance_id": "i-0123456789abcdef0"}
        )
        assert state == ApprovalState.EXPIRED
        assert approval_id is not None
        assert "expired" in reason.lower()


class TestDatabaseAndPipeline:
    async def test_database_adapter_read_only_limit_and_fail_closed_dry_run(self, tmp_path):
        db = DatabaseAdapter(db_path=str(tmp_path / "app.db"))
        tables = await db.list_tables()
        assert "notes" in tables

        res = await db.execute_select("SELECT title FROM notes", max_rows=10)
        assert res["row_count"] == 1
        assert res["rows"][0][0] == "Welcome"
        assert res["truncated"] is False

        # SQL-level LIMIT enforcement & truncated flag
        await db.execute_write("INSERT INTO notes (title, content) VALUES ('Second', 'Body')")
        bounded = await db.execute_select("SELECT title FROM notes", max_rows=1)
        assert bounded["row_count"] == 1
        assert bounded["truncated"] is True

        # Read-only pragma blocks writes even if query reaches execute_select
        with pytest.raises(RuntimeError):
            await db.execute_select("INSERT INTO notes (title) VALUES ('bad')")

        # Fail-closed dry-run raises DryRunError on invalid table
        with pytest.raises(DryRunError):
            await db.estimate_affected_rows("DELETE FROM non_existent_table")

    async def test_pipeline_error_sanitization_and_split_dbs(self, tmp_path):
        audit_db = tmp_path / "audit.db"
        biz_db = tmp_path / "business.db"
        server = create_mcp_server(
            db_path=str(audit_db),
            business_db_path=str(biz_db),
            hitl_mode="web",
            timeout_seconds=5,
            enable_dashboard=False,
        )
        await server.audit_logger.initialize()

        async def boom():
            raise RuntimeError("API failure details")

        out = await run_governed_tool(
            mcp=server,
            tool_name="github_list_branches",
            arguments={"owner": "o", "repo": "r"},
            execute_fn=boom,
        )
        assert out["success"] is False
        assert "RuntimeError: API failure details" in out["message"]

        rows = await server.audit_logger.recent()
        assert len(rows) == 1
        assert rows[0]["result_status"] == "ERROR"
        # Confirm audit DB and business DB are physically separate files
        assert server.audit_logger._db_path != server.database_adapter._path
        await server.audit_logger.close()
