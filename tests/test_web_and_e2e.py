"""
End-to-End tests for the FastAPI HITL Dashboard, Slack Interactivity Webhook,
and FastMCP Client <-> Server tool execution (with server-bound environments).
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
            home = await client.get("/")
            assert home.status_code == 200
            assert "MCP Human-in-the-Loop Governance Dashboard" in home.text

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

            approve_resp = await client.post(
                f"/api/pending/{aid}/approve",
                json={"reason": "Verified migration", "approver_id": "lead_eng"},
            )
            assert approve_resp.status_code == 200
            state, reason, _, _ = await eval_task
            assert state.value == "APPROVED"
            assert reason == "Verified migration"

        await audit.close()

    async def test_slack_webhook_fails_closed_without_secret_and_verifies_hmac(self, tmp_path):
        # 1. Fail closed (503) when SLACK_SIGNING_SECRET is unset
        unconfigured_notifier = SlackApprovalNotifier(signing_secret="")
        mgr_unconf = ApprovalManager(RiskClassifier(), timeout_seconds=5, mode="web", slack_notifier=unconfigured_notifier)
        audit_unconf = AuditLogger(db_path=str(tmp_path / "slack_unconf.db"))
        await audit_unconf.initialize()
        app_unconf = create_dashboard_app(mgr_unconf, audit_unconf, slack_notifier=unconfigured_notifier)

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_unconf), base_url="http://test") as client:
            res_503 = await client.post("/slack/interactions", data={"payload": "{}"})
            assert res_503.status_code == 503
        await audit_unconf.close()

        # 2. Verify HMAC-SHA256 when secret is set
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

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            bad_resp = await client.post(
                "/slack/interactions",
                content=body,
                headers={"Content-Type": "application/x-www-form-urlencoded", "X-Slack-Request-Timestamp": ts, "X-Slack-Signature": "v0=invalid"},
            )
            assert bad_resp.status_code == 401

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
    async def test_mcp_client_lists_all_15_tools_and_enforces_server_bound_env(self, tmp_path):
        audit_db = str(tmp_path / "e2e_audit.db")
        biz_db = str(tmp_path / "e2e_business.db")

        server = create_mcp_server(
            db_path=audit_db,
            business_db_path=biz_db,
            environment="development",
            hmac_secret="e2e-shared-hmac-secret",
            hitl_mode="web",
            timeout_seconds=5,
            enable_dashboard=False,
        )

        async with Client(server) as client:
            tools = await client.list_tools()
            tool_map = {t.name: t for t in tools}
            assert len(tool_map) == 15
            # Verify LLM schema no longer exposes `environment` on DB/AWS tools
            assert "environment" not in tool_map["database_select"].inputSchema.get("properties", {})
            assert "environment" not in tool_map["database_write"].inputSchema.get("properties", {})
            assert "environment" not in tool_map["aws_describe_ec2_instances"].inputSchema.get("properties", {})
            assert "environment" not in tool_map["aws_terminate_ec2_instance"].inputSchema.get("properties", {})

            # 1. LOW-risk database_select auto-executes on dev server
            sel = await client.call_tool(
                "database_select",
                {"query": "SELECT title FROM notes", "max_rows": 10},
            )
            sel_data = json.loads(sel.content[0].text)
            assert sel_data["success"] is True
            assert sel_data["approval_state"] == "AUTO_APPROVED"
            assert sel_data["data"]["rows"][0][0] == "Welcome"

            # 2. Invalid SQL rejected at Stage 2 without touching DB
            bad = await client.call_tool(
                "database_select",
                {"query": "DROP TABLE notes"},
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
                        "affected_rows_estimate": 1,
                    },
                )
            )
            await asyncio.sleep(0.05)
            pending = server.approval_manager.get_pending_requests()
            assert len(pending) == 1
            await server.approval_manager.resolve(
                pending[0].approval_id, approved=True, reason="Approved in E2E test", approver_id="tester"
            )
            write_res = await write_task
            write_data = json.loads(write_res.content[0].text)
            assert write_data["success"] is True
            assert write_data["approval_state"] == "APPROVED"

        # 4. Server bound to PRODUCTION forces HIGH-risk approval on database_select
        prod_server = create_mcp_server(
            db_path=audit_db,
            business_db_path=biz_db,
            environment="production",
            hmac_secret="e2e-shared-hmac-secret",
            hitl_mode="web",
            timeout_seconds=5,
            enable_dashboard=False,
        )
        async with Client(prod_server) as prod_client:
            prod_task = asyncio.create_task(
                prod_client.call_tool("database_select", {"query": "SELECT title FROM notes"})
            )
            await asyncio.sleep(0.05)
            prod_pending = prod_server.approval_manager.get_pending_requests()
            assert len(prod_pending) == 1
            assert prod_pending[0].risk_result.risk_tier.value == "HIGH"
            await prod_server.approval_manager.resolve(
                prod_pending[0].approval_id, approved=False, reason="Prod freeze", approver_id="sre"
            )
            prod_data = json.loads((await prod_task).content[0].text)
            assert prod_data["success"] is False
            assert prod_data["risk_tier"] == "HIGH"

        audit_check = AuditLogger(db_path=audit_db, hmac_secret="e2e-shared-hmac-secret")
        await audit_check.initialize()
        rows = await audit_check.recent()
        assert len(rows) == 3
        assert (await audit_check.verify_integrity())["valid"] is True
        await audit_check.close()
