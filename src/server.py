"""
MCP Server with Human-in-the-Loop — Entry Point
================================================
6-stage governance pipeline:
  1. Tool Exposure       (FastMCP tool decorators — 15 tools across 5 services)
  2. Argument Validation (Pydantic v2 + sqlglot AST SQL guardrails)
  3. Risk Classification (RiskClassifier + policies.yaml + server-bound environment)
  4. HITL Approval Gate  (ApprovalManager: Web Dashboard / Slack / CLI + Redis Pub/Sub)
  5. Resilient Execution (Adapters with retries + separate business DB pools + safe errors)
  6. Audit Logging       (HMAC-SHA256 hash-chained, lock-serialized separate Audit DB)
"""

from __future__ import annotations

import asyncio
import hmac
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
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from src.adapters.database_adapter import DatabaseAdapter
from src.audit.logger import AuditLogger
from src.hitl.approval_manager import ApprovalManager
from src.hitl.state_store import ApprovalStateStore
from src.risk.classifier import RiskClassifier
from src.tools import (
    aws_tools,
    database_tools,
    github_tools,
    notion_tools,
    slack_tools,
)
from src.validation.schemas import Environment
from src.web.dashboard import create_dashboard_app

load_dotenv(PROJECT_ROOT / ".env")

# Route all server logs strictly to stderr so MCP stdio JSON-RPC on stdout stays clean
logging.basicConfig(
    level=os.getenv("AUDIT_LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("mcp-hitl.server")


class McpBearerAuthMiddleware(BaseHTTPMiddleware):
    """Enforces constant-time Bearer token authentication on HTTP MCP requests."""

    def __init__(self, app, token: str):
        super().__init__(app)
        self._token = token

    async def dispatch(self, request: Request, call_next):
        auth_header = request.headers.get("authorization", "")
        supplied = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
        if not supplied or not hmac.compare_digest(supplied, self._token):
            return JSONResponse(
                {"error": "Unauthorized: valid Bearer token required for MCP HTTP endpoint."},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await call_next(request)


def resolve_http_auth_token(auth_token: str | None = None) -> str:
    """Resolve and validate the HTTP MCP Bearer token (fail closed unless explicitly allowed)."""
    token = (auth_token if auth_token is not None else os.getenv("MCP_HTTP_AUTH_TOKEN", "")).strip()
    if not token or "your_" in token:
        allow_unauth = os.getenv("MCP_HTTP_ALLOW_UNAUTHENTICATED", "false").lower() == "true"
        if allow_unauth:
            logger.warning("MCP HTTP endpoint running WITHOUT auth (MCP_HTTP_ALLOW_UNAUTHENTICATED=true).")
            return ""
        raise EnvironmentError(
            "MCP_HTTP_AUTH_TOKEN must be set when running MCP over Streamable HTTP. "
            "(Set MCP_HTTP_ALLOW_UNAUTHENTICATED=true only for local unauthenticated testing.)"
        )
    return token


def build_http_mcp_middleware(auth_token: str | None = None) -> list[Middleware]:
    token = resolve_http_auth_token(auth_token)
    if not token:
        return []
    return [Middleware(McpBearerAuthMiddleware, token=token)]


def build_http_app(server: FastMCP, auth_token: str | None = None):
    """Build the authenticated Starlette ASGI app for Streamable HTTP MCP."""
    return server.http_app(middleware=build_http_mcp_middleware(auth_token))


def _resolve_target_environments(
    *,
    environment: str | None = None,
    database_env: str | None = None,
    aws_env: str | None = None,
) -> dict[str, str]:
    base = Environment((environment or os.getenv("SERVER_ENVIRONMENT", "development")).strip().lower()).value
    db_bound = Environment((database_env or os.getenv("DATABASE_ENV", base)).strip().lower()).value
    aws_bound = Environment((aws_env or os.getenv("AWS_ENV", base)).strip().lower()).value
    return {"default": base, "database": db_bound, "aws": aws_bound}


def create_mcp_server(
    *,
    db_path: str | None = None,
    business_db_path: str | None = None,
    audit_database_url: str | None = None,
    business_database_url: str | None = None,
    hmac_secret: str | None = None,
    require_hmac_secret: bool | None = None,
    redis_url: str | None = None,
    hitl_mode: str | None = None,
    timeout_seconds: float | None = None,
    enable_dashboard: bool | None = None,
    environment: str | None = None,
    database_env: str | None = None,
    aws_env: str | None = None,
) -> FastMCP:
    """Build and configure the FastMCP governance server (factory for app & tests)."""
    bound_envs = _resolve_target_environments(
        environment=environment, database_env=database_env, aws_env=aws_env
    )
    strict_hmac = (
        require_hmac_secret
        if require_hmac_secret is not None
        else bound_envs["default"] == Environment.production.value
    )

    classifier = RiskClassifier()
    state_store = ApprovalStateStore(redis_url=redis_url)
    manager = ApprovalManager(
        risk_classifier=classifier,
        timeout_seconds=timeout_seconds,
        mode=hitl_mode,
        state_store=state_store,
    )
    audit = AuditLogger(
        db_path=db_path,
        database_url=audit_database_url,
        hmac_secret=hmac_secret,
        require_hmac_secret=strict_hmac,
    )
    business_db = DatabaseAdapter(
        db_path=business_db_path,
        database_url=business_database_url,
    )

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
            "HITL Governance MCP Server started (mode=%s, envs=%s, audit_db=%s, target_db=%s)",
            manager.mode,
            bound_envs,
            audit._db_path.resolve() if not audit._pg_url else "postgresql",
            business_db._path.resolve() if not business_db._pg_url else "postgresql",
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
            await business_db.close()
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
    server.database_adapter = business_db
    server.target_environments = bound_envs
    server.get_target_environment = lambda svc: bound_envs.get(svc, bound_envs["default"])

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
        http_middleware = build_http_mcp_middleware()
        mcp.run(
            transport="streamable-http",
            host=host,
            port=port,
            middleware=http_middleware,
        )
    else:
        mcp.run(show_banner=False)
