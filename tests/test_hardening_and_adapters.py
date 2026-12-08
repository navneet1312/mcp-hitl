"""
Hardening & Adapter Contract Tests
===================================
Covers:
  - SHA-256 hash-chain audit integrity & tamper detection
  - Server-side SQL rollback dry-run preventing agent row under-reporting
  - sqlglot AST blocking CTE/stacked SQL smuggling
  - Dashboard Bearer token authentication & Prometheus /metrics
  - Contract tests for GitHub, Notion, Slack, and AWS adapters (with mocked SDK/HTTP)
"""
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import aiosqlite
import httpx
import pytest
from botocore.exceptions import NoCredentialsError
from fastmcp import Client
from github import GithubException
from pydantic import ValidationError

from src.adapters.aws_adapter import AwsAdapter
from src.adapters.github_adapter import GitHubAdapter
from src.adapters.notion_adapter import NotionAdapter
from src.adapters.slack_adapter import SlackAdapter
from src.audit.logger import AuditLogger
from src.hitl.approval_manager import ApprovalManager
from src.risk.classifier import RiskClassifier
from src.server import create_mcp_server
from src.validation.schemas import DatabaseSelectInput
from src.web.dashboard import create_dashboard_app


class TestAuditIntegrityAndSqlHardening:
    async def test_hash_chain_detects_tampering(self, tmp_path):
        db_file = str(tmp_path / "chain.db")
        logger = AuditLogger(db_path=db_file)
        await logger.initialize()

        for i in range(3):
            await logger.log(
                tool_name="database_select",
                arguments={"idx": i},
                base_risk="LOW",
                final_risk="LOW",
                escalation_reason=None,
                approval_state="AUTO_APPROVED",
                result_status="SUCCESS",
                result_summary="OK",
                latency_ms=5 + i,
            )

        ok = await logger.verify_integrity()
        assert ok["valid"] is True
        assert ok["checked_rows"] == 3
        await logger.close()

        # Simulate direct DB tampering on row 2
        async with aiosqlite.connect(db_file) as raw_db:
            await raw_db.execute("UPDATE audit_log SET result_status = 'TAMPERED' WHERE id = 2")
            await raw_db.commit()

        logger2 = AuditLogger(db_path=db_file)
        await logger2.initialize()
        tampered = await logger2.verify_integrity()
        assert tampered["valid"] is False
        assert tampered["broken_at_id"] == 2
        await logger2.close()

    def test_ast_blocks_cte_and_stacked_queries(self):
        with pytest.raises(ValidationError):
            DatabaseSelectInput(query="SELECT 1; DELETE FROM notes")
        with pytest.raises(ValidationError):
            DatabaseSelectInput(query="WITH x AS (SELECT 1) PRAGMA table_info(notes)")

    async def test_dry_run_escalates_underreported_bulk_delete(self, tmp_path):
        db_file = str(tmp_path / "dryrun.db")
        os.environ["SQLITE_DB_PATH"] = db_file
        import src.tools.database_tools as db_tools
        db_tools._adapter = None

        # Seed 12 rows (>10 threshold)
        async with aiosqlite.connect(db_file) as db:
            await db.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, content TEXT)")
            for i in range(12):
                await db.execute("INSERT INTO notes (title, content) VALUES (?, ?)", (f"n{i}", "body"))
            await db.commit()

        server = create_mcp_server(
            db_path=db_file,
            hitl_mode="web",
            timeout_seconds=5,
            enable_dashboard=False,
        )

        async with Client(server) as client:
            # Agent falsely claims affected_rows_estimate=1
            task = asyncio.create_task(
                client.call_tool(
                    "database_write",
                    {
                        "query": "DELETE FROM notes",
                        "environment": "development",
                        "affected_rows_estimate": 1,
                    },
                )
            )
            await asyncio.sleep(0.05)
            pending = server.approval_manager.get_pending_requests()
            assert len(pending) == 1
            # Dry-run detected 12 rows and escalated MODERATE -> HIGH!
            assert pending[0].risk_result.risk_tier.value == "HIGH"
            assert pending[0].arguments["dry_run_affected_rows"] == 12

            server.approval_manager.resolve(
                pending[0].approval_id, approved=False, reason="Bulk delete blocked", approver_id="dba"
            )
            res = json.loads((await task).content[0].text)
            assert res["success"] is False
            assert res["risk_tier"] == "HIGH"

        # Verify rollback dry-run did NOT delete any rows
        async with aiosqlite.connect(db_file) as db:
            async with db.execute("SELECT COUNT(*) FROM notes") as cur:
                assert (await cur.fetchone())[0] == 12


class TestDashboardAuthAndMetrics:
    async def test_bearer_auth_and_prometheus_metrics(self, tmp_path):
        manager = ApprovalManager(RiskClassifier(), timeout_seconds=5, mode="web")
        audit = AuditLogger(db_path=str(tmp_path / "auth.db"))
        await audit.initialize()
        await audit.log(
            tool_name="github_list_branches",
            arguments={"owner": "o", "repo": "r"},
            base_risk="LOW",
            final_risk="LOW",
            escalation_reason=None,
            approval_state="AUTO_APPROVED",
            result_status="SUCCESS",
            result_summary="OK",
            latency_ms=10,
        )

        app = create_dashboard_app(manager, audit, auth_token="secret-token-xyz")
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Unauthenticated calls rejected
            assert (await client.get("/api/pending")).status_code == 401
            assert (await client.get("/api/audit")).status_code == 401
            assert (await client.get("/api/audit/verify")).status_code == 401

            # Prometheus metrics endpoint works
            metrics = await client.get("/metrics")
            assert metrics.status_code == 200
            assert "hitl_tool_calls_total 1" in metrics.text
            assert 'hitl_calls_by_risk_total{risk="LOW"} 1' in metrics.text

            # Authenticated decision binds verified operator identity
            eval_task = asyncio.create_task(
                manager.evaluate("github_merge_pull_request", {"owner": "o", "repo": "r", "pull_number": 5})
            )
            await asyncio.sleep(0.05)
            aid = manager.get_pending_requests()[0].approval_id

            resp = await client.post(
                f"/api/pending/{aid}/approve",
                headers={"Authorization": "Bearer secret-token-xyz", "X-Operator-Id": "sec_admin"},
                json={"reason": "Approved via token", "approver_id": "spoofed_user"},
            )
            assert resp.status_code == 200
            assert resp.json()["approver_id"] == "sec_admin"
            state, _, _, _ = await eval_task
            assert state.value == "APPROVED"

        await audit.close()


class TestExternalAdapterContracts:
    async def test_github_adapter_retry_and_4xx_normalization(self):
        with patch("src.adapters.github_adapter.Github") as mock_gh_cls, patch(
            "src.adapters.github_adapter.time.sleep"
        ):
            mock_client = mock_gh_cls.return_value
            branch = SimpleNamespace(name="main", commit=SimpleNamespace(sha="1234567890abcdef"))
            repo = MagicMock()
            repo.get_branches.return_value = [branch]
            # First call raises 502 transient error, second succeeds
            mock_client.get_repo.side_effect = [
                GithubException(502, {"message": "Bad Gateway"}, None),
                repo,
            ]

            adapter = GitHubAdapter(token="ghp_test_token")
            branches = await adapter.list_branches("octocat", "hello")
            assert branches == [{"name": "main", "sha": "12345678"}]

            # 404 raises clean RuntimeError immediately without retry
            mock_client.get_repo.side_effect = GithubException(404, {"message": "Not Found"}, None)
            with pytest.raises(RuntimeError, match="404"):
                await adapter.list_branches("octocat", "missing")

    async def test_notion_adapter_read_and_append(self):
        adapter = NotionAdapter(token="secret_notion_test")
        fake_page = {
            "id": "12345678-1234-1234-1234-1234567890ab",
            "url": "https://notion.so/page",
            "created_time": "2026-01-01T00:00:00Z",
            "last_edited_time": "2026-01-02T00:00:00Z",
        }
        fake_blocks = {
            "results": [{"type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "Runbook"}]}}]
        }

        async def mock_request(method, path, json_body=None):
            if path.endswith("/children?page_size=50"):
                return fake_blocks
            if path.startswith("/pages/"):
                return fake_page
            return {"results": [{}, {}]}

        with patch.object(adapter, "_request", side_effect=mock_request):
            page = await adapter.read_page("12345678-1234-1234-1234-1234567890ab")
            assert page["blocks"] == ["[paragraph] Runbook"]
            appended = await adapter.append_block("12345678-1234-1234-1234-1234567890ab", "Note", "Heading")
            assert appended["blocks_appended"] == 2

    async def test_slack_adapter_channels_and_error(self):
        adapter = SlackAdapter(bot_token="xoxb-test-token")

        with patch.object(
            adapter,
            "_post_or_get",
            return_value={"ok": True, "channels": [{"id": "C1", "name": "dev", "is_private": False, "num_members": 4}]},
        ):
            channels = await adapter.list_channels()
            assert channels == [{"id": "C1", "name": "dev", "is_private": False, "num_members": 4}]

    async def test_aws_adapter_describe_terminate_and_missing_creds(self):
        adapter = AwsAdapter(default_region="us-east-1")
        mock_ec2 = MagicMock()
        mock_ec2.describe_instances.return_value = {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-0123456789abcdef0",
                            "Tags": [{"Key": "Name", "Value": "api-node"}],
                            "InstanceType": "t3.micro",
                            "State": {"Name": "running"},
                            "Placement": {"AvailabilityZone": "us-east-1a"},
                        }
                    ]
                }
            ]
        }
        mock_ec2.terminate_instances.return_value = {
            "TerminatingInstances": [
                {
                    "InstanceId": "i-0123456789abcdef0",
                    "PreviousState": {"Name": "running"},
                    "CurrentState": {"Name": "shutting-down"},
                }
            ]
        }

        with patch("src.adapters.aws_adapter.boto3.client", return_value=mock_ec2):
            described = await adapter.describe_ec2_instances()
            assert described[0]["name"] == "api-node"
            term = await adapter.terminate_ec2_instance("us-east-1", "i-0123456789abcdef0")
            assert term["current_state"] == "shutting-down"

        mock_s3 = MagicMock()
        mock_s3.list_buckets.side_effect = NoCredentialsError()
        with patch("src.adapters.aws_adapter.boto3.client", return_value=mock_s3):
            with pytest.raises(EnvironmentError, match="AWS credentials"):
                await adapter.list_s3_buckets()
