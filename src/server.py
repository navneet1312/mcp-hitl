"""
MCP Server with Human-in-the-Loop — Entry Point
================================================
6-stage governance pipeline:
  1. Tool Exposure       (FastMCP tool decorators — 15 tools across 5 services)
  2. Argument Validation (Pydantic v2 — inside each tool module)
  3. Risk Classification (RiskClassifier + policies.yaml)
  4. HITL Approval Gate  (ApprovalManager: Web Dashboard / Slack Block Kit / CLI)
  5. Resilient Execution (Adapters with retries + error normalization)
  6. Audit Logging       (AuditLogger → SQLite)
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

# Ensure project root is on sys.path even when launched by GUI clients (e.g. Claude Desktop)
# that do not honor `cwd`.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import uvicorn
from dotenv import load_dotenv
from fastmcp import FastMCP

from src.audit.logger import AuditLogger
from src.hitl.approval_manager import ApprovalManager
from src.risk.classifier import RiskClassifier
from src.tools import (
    aws_tools,
    database_tools,
    github_tools,
    notion_tools,
    slack_tools,
)
from src.web.dashboard import create_dashboard_app

load_dotenv(PROJECT_ROOT / ".env")

# Route all server logs strictly to stderr so MCP stdio JSON-RPC on stdout stays clean
logging.basicConfig(
    level=os.getenv("AUDIT_LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("mcp-hitl.server")


def create_mcp_server(
    *,
    db_path: str | None = None,
    hitl_mode: str | None = None,
    timeout_seconds: int | None = None,
    enable_dashboard: bool | None = None,
) -> FastMCP:
    """Build and configure the FastMCP governance server (factory for app & tests)."""
    classifier = RiskClassifier()
    manager = ApprovalManager(
        risk_classifier=classifier,
        timeout_seconds=timeout_seconds,
        mode=hitl_mode,
    )
    audit = AuditLogger(db_path=db_path)

    should_run_dashboard = (
        enable_dashboard
        if enable_dashboard is not None
        else os.getenv("ENABLE_DASHBOARD", "true").lower() == "true"
    )

    @asynccontextmanager
    async def lifespan(server: FastMCP):
        await audit.initialize()
        web_server: uvicorn.Server | None = None
        web_task: asyncio.Task | None = None

        if should_run_dashboard:
            host = os.getenv("DASHBOARD_HOST", "127.0.0.1")
            port = int(os.getenv("DASHBOARD_PORT", "8080"))
            app = create_dashboard_app(manager, audit)
            config = uvicorn.Config(
                app,
                host=host,
                port=port,
                log_level="warning",
                access_log=False,
            )
            web_server = uvicorn.Server(config)

            async def _serve_dashboard() -> None:
                try:
                    await web_server.serve()
                except BaseException as exc:
                    logger.warning("Web HITL Dashboard could not bind %s:%d (%s)", host, port, exc)

            web_task = asyncio.create_task(_serve_dashboard())
            logger.info("Web HITL Dashboard listening at http://%s:%d", host, port)

        logger.info(
            "HITL Governance MCP Server started (mode=%s, audit_db=%s)",
            manager.mode,
            audit._db_path.resolve(),
        )
        try:
            yield
        finally:
            if web_server is not None:
                web_server.should_exit = True
            if web_task is not None:
                try:
                    await asyncio.wait_for(web_task, timeout=3.0)
                except (asyncio.TimeoutError, Exception):
                    web_task.cancel()
            await manager.close()
            await audit.close()
            logger.info("HITL Governance MCP Server stopped.")

    server = FastMCP(
        name="hitl-governance-server",
        instructions=(
            "You are connected to a governance-layer MCP server. "
            "Every tool call passes through Pydantic validation, risk classification "
            "(LOW / MODERATE / HIGH), and (for Moderate/High-risk actions) a Human-in-the-Loop "
            "approval gate before execution. If a human rejects an action, adjust your plan gracefully."
        ),
        lifespan=lifespan,
    )

    server.risk_classifier = classifier
    server.approval_manager = manager
    server.audit_logger = audit

    # Register all 5 enterprise tool modules (15 tools total)
    github_tools.register(server)
    database_tools.register(server)
    notion_tools.register(server)
    slack_tools.register(server)
    aws_tools.register(server)

    return server


mcp = create_mcp_server()

if __name__ == "__main__":
    transport = os.getenv("MCP_TRANSPORT", "stdio").lower()
    if transport in ("http", "streamable-http"):
        host = os.getenv("MCP_HTTP_HOST", "127.0.0.1")
        port = int(os.getenv("MCP_HTTP_PORT", "8000"))
        mcp.run(transport="streamable-http", host=host, port=port)
    else:
        mcp.run(show_banner=False)
