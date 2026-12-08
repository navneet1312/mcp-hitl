"""
End-to-End tests for the FastAPI HITL Dashboard, Slack Interactivity Webhook,
and FastMCP Client <-> Server tool execution.
"""
import asyncio
import hashlib
import hmac
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import httpx
from fastmcp import Client
from src.audit.logger import AuditLogger
from src.hitl.approval_manager import ApprovalManager
from src.hitl.slack_notifier import SlackApprovalNotifier
from src.risk.classifier import RiskClassifier
from src.server import create_mcp_server
from src.web.dashboard import create_dashboard_app


class TestWebDashboardAndSlackWebhook:
    async def test_dashboard_approve_flow_and_audit_api(self, tmp_path):
        classifier = RiskClassifier()
        manager = ApprovalManager(classifier, timeout_seconds=5, mode="web")
        audit = AuditLogger(db_path=str(tmp_path / "dash.db"))
        await audit.initialize()
        app = create_dashboard_app(manager, audit)

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Home page renders
            home = await client.get("/")
            assert home.status_code == 200
            assert "MCP Human-in-the-Loop Governance Dashboard" in home.text

            # Trigger a pending approval
            eval_task = asyncio.create_task(
                manager.evaluate("database_write", {"query": "INSERT INTO notes (title) VALUES ('x')", "environment": "production"})
            )
            await asyncio.sleep(0.05)

            pending_resp = await client.get("/api/pending")
            assert pending_resp.status_code == 200
            pending_list = pending_resp.json()["pending"]
            assert len(pending_list) == 1
            assert pending_list[0]["risk_tier"] == "HIGH"
            aid = pending_list[0]["approval_id"]

            # Approve via REST API
            approve_resp = await client.post(
                f"/api/pending/{aid}/approve",
                json={"reason": "Verified migration", "approver_id": "lead_eng"},
            )
            assert approve_resp.status_code == 200
            state, reason, _, _ = await eval_task
            assert state.value == "APPROVED"
            assert reason == "Verified migration"

        await audit.close()

    async def test_slack_webhook_hmac_verification_and_rejection(self, tmp_path):
        secret = "test_signing_secret_123"
        notifier = SlackApprovalNotifier(signing_secret=secret)
        manager = ApprovalManager(RiskClassifier(), timeout_seconds=5, mode="web", slack_notifier=notifier)
        audit = AuditLogger(db_path=str(tmp_path / "slack.db"))
        await audit.initialize()
        app = create_dashboard_app(manager, audit, slack_notifier=notifier)

        eval_task = asyncio.create_task(
            manager.evaluate("github_merge_pull_request", {"owner": "acme", "repo": "api", "pull_number": 99})
        )
        await asyncio.sleep(0.05)
        aid = manager.get_pending_requests()[0].approval_id

        payload_str = json.dumps({
            "user": {"username": "sre_oncall"},
            "actions": [{"action_id": "hitl_reject", "value": aid}],
        })
        from urllib.parse import urlencode
        body = urlencode({"payload": payload_str}).encode("utf-8")
        ts = str(int(time.time()))
        sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # Invalid signature must be rejected with 401
            bad_resp = await client.post(
                "/slack/interactions",
                content=body,
                headers={"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": "v0=invalid"},
            )
            assert bad_resp.status_code == 401

            # Valid signature resolves the pending request as REJECTED
            ok_resp = await client.post(
                "/slack/interactions",
                content=body,
                headers={"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": sig},
            )
            assert ok_resp.status_code == 200
            assert "REJECTED" in ok_resp.json()["text"]

        state, reason, _, _ = await eval_task
        assert state.value == "REJECTED"
        assert "@sre_oncall" in reason
        await audit.close()


class TestMcpEndToEnd:
    async def test_mcp_client_lists_all_15_tools_and_executes_governed_flow(self, tmp_path):
        db_file = str(tmp_path / "e2e.db")
        # Ensure DatabaseAdapter uses the same temp DB
        os.environ["SQLITE_DB_PATH"] = db_file
        import src.tools.database_tools as db_tools
        db_tools._adapter = None

        server = create_mcp_server(
            db_path=db_file,
            hitl_mode="web",
            timeout_seconds=5,
            enable_dashboard=False,
        )

        async with Client(server) as client:
            tools = await client.list_tools()
            tool_names = {t.name for t in tools}
            assert len(tool_names) == 15
            assert {
                "github_list_branches",
                "database_select",
                "database_write",
                "notion_read_page",
                "slack_post_message",
                "aws_terminate_ec2_instance",
            }.issubset(tool_names)

            # 1. LOW-risk database_select auto-executes
            sel = await client.call_tool(
                "database_select",
                {"query": "SELECT title FROM notes", "environment": "development", "max_rows": 10},
            )
            sel_data = json.loads(sel.content[0].text)
            assert sel_data["success"] is True
            assert sel_data["approval_state"] == "AUTO_APPROVED"
            assert sel_data["data"]["rows"][0][0] == "Welcome"

            # 2. Invalid SQL rejected at Stage 2 without touching DB
            bad = await client.call_tool(
                "database_select",
                {"query": "DROP TABLE notes", "environment": "development"},
            )
            bad_data = json.loads(bad.content[0].text)
            assert bad_data["success"] is False
            assert "Validation error" in bad_data["message"]

            # 3. MODERATE-risk database_write pauses until human approves
            write_task = asyncio.create_task(
                client.call_tool(
                    "database_write",
                    {
                        "query": "INSERT INTO notes (title, content) VALUES ('E2E', 'Approved row')",
                        "environment": "development",
                        "affected_rows_estimate": 1,
                    },
                )
            )
            await asyncio.sleep(0.05)
            pending = server.approval_manager.get_pending_requests()
            assert len(pending) == 1
            server.approval_manager.resolve(
                pending[0].approval_id, approved=True, reason="Approved in E2E test", approver_id="tester"
            )
            write_res = await write_task
            write_data = json.loads(write_res.content[0].text)
            assert write_data["success"] is True
            assert write_data["approval_state"] == "APPROVED"

        # Verify audit trail recorded both AUTO_APPROVED and APPROVED calls
        audit_check = AuditLogger(db_path=db_file)
        await audit_check.initialize()
        rows = await audit_check.recent()
        assert len(rows) == 2
        await audit_check.close()
