# MCP Server with Human-in-the-Loop (HITL)

[![CI](https://github.com/navneet1312/mcp-hitl/actions/workflows/ci.yml/badge.svg)](https://github.com/navneet1312/mcp-hitl/actions/workflows/ci.yml)

A production-grade **Model Context Protocol (MCP)** governance middleware that sits between an AI agent and external enterprise services (**GitHub, Notion, Slack, Databases, and AWS**). Every tool call passes through a **6-stage governance pipeline** before executing.

## 6-Stage Governance Pipeline

```
AI Agent (JSON-RPC tools/call)
   │
   ▼
1. Tool Exposure Layer      (FastMCP — 15 tools across 5 enterprise services; optional HTTP Bearer auth)
   │
   ▼
2. Argument Validation      (Pydantic v2 + sqlglot AST SQL parser + restricted table & ARN guards)
   │   └─ invalid ──► Structured validation error (agent self-corrects)
   ▼
3. Risk Classification      (YAML Policy Registry + server-bound environment + fail-closed SQL dry-run)
   │
   ▼
4. HITL Permission Gate     (Async state machine: PENDING → APPROVED | REJECTED | EXPIRED)
   │   ├─ LOW risk       ──► AUTO_APPROVED (immediate execution)
   │   └─ MODERATE/HIGH  ──► Paused (Authenticated Web Dashboard / Slack Block Kit / CLI)
   │                         Multi-worker Redis state + Pub/Sub resolution when REDIS_URL is set
   ▼
5. Resilient Execution      (Adapters with 429/5xx backoff, separated RO/RW pools, SQL LIMIT pushdown)
   │
   ▼
6. Immutable Audit Log      (Keyed HMAC-SHA256 hash-chained, lock-serialized isolated Audit DB + /metrics)
```

## Quick Start

### Option A — Local (Zero-Config SQLite)
```bash
pip install -e ".[dev]"
cp .env.example .env
python -m pytest tests/ -v
python demo.py            # Automated simulation
python demo.py --web      # Interactive browser approvals at http://127.0.0.1:8080
```

### Option B — Production Stack (Docker Compose: PostgreSQL + Redis + HTTP MCP)
```bash
docker compose up --build
# MCP Streamable HTTP (Bearer protected): http://127.0.0.1:8000/mcp
# Web HITL Dashboard:                     http://127.0.0.1:8080
# Prometheus Metrics:                     http://127.0.0.1:8080/metrics
```

## Exposed Tools (15 Tools Across 5 Services)

| Service | Tool | Base Risk | Contextual Escalation |
|---------|------|-----------|-----------------------|
| **GitHub** | `github_list_branches`, `github_get_repo_info`, `github_list_commits` | 🟢 LOW | — |
| **GitHub** | `github_create_issue` | 🟡 MODERATE | — |
| **GitHub** | `github_merge_pull_request` | 🔴 HIGH | — |
| **Database** | `database_list_tables`, `database_select` | 🟢 LOW | Server-bound `production` → 🔴 HIGH; `max_rows > 500` → 🟡 MODERATE |
| **Database** | `database_write` | 🟡 MODERATE | Fail-closed rollback dry-run > 10 rows or server-bound `production` → 🔴 HIGH |
| **Notion** | `notion_read_page` | 🟢 LOW | — |
| **Notion** | `notion_append_block` | 🟡 MODERATE | — |
| **Slack** | `slack_list_channels` | 🟢 LOW | — |
| **Slack** | `slack_post_message` | 🟡 MODERATE | `is_announcement=true` or `#general` / `*announcement*` → 🔴 HIGH |
| **AWS** | `aws_list_s3_buckets` | 🟢 LOW | — |
| **AWS** | `aws_describe_ec2_instances` | 🟢 LOW | Server-bound `production` → 🟡 MODERATE |
| **AWS** | `aws_terminate_ec2_instance` | 🔴 HIGH | — |

## Security Architecture Highlights

- **Server-Bound Target Environments:** `environment` is removed from all LLM tool schemas and bound strictly via `SERVER_ENVIRONMENT` / `DATABASE_ENV` / `AWS_ENV`, preventing agents from downgrading production operations.
- **Physically Isolated Audit & Business Databases:** Business queries target `TARGET_DATABASE_URL` / `TARGET_SQLITE_DB_PATH` while audit telemetry writes to `AUDIT_DATABASE_URL` / `AUDIT_SQLITE_DB_PATH`, plus AST blocking of `audit_log` and system tables.
- **Race-Free Keyed HMAC-SHA256 Audit Chain:** Serialized via `asyncio.Lock` + SQLite `BEGIN IMMEDIATE` / PostgreSQL `pg_advisory_xact_lock`, keyed with `AUDIT_HMAC_SECRET` (fail-closed in production) and verifiable via `GET /api/audit/verify`.
- **AST SQL Validation (`sqlglot`), Fail-Closed Dry-Run & SQL `LIMIT` Pushdown:** Blocks stacked/CTE smuggling, errors out (or escalates to `HIGH` on uncertain counts) during write dry-runs, and wraps `SELECT` queries in SQL-level `LIMIT`.
- **Fail-Closed Auth Everywhere:** `SLACK_SIGNING_SECRET` is mandatory for `/slack/interactions` (`503` if unset, `401` on invalid signature); `MCP_HTTP_AUTH_TOKEN` enforces Bearer auth on the HTTP MCP endpoint; `DASHBOARD_AUTH_TOKEN` protects all Dashboard APIs.
- **Multi-Worker Redis HITL Coordination:** Pending requests persist in Redis sorted sets/keys so any worker can list and resolve another worker's paused tool call via Redis Pub/Sub.
- **Real Postgres + Redis CI:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs unit, security, concurrency, and multi-worker integration tests against live PostgreSQL 16 and Redis 7 service containers.

## Adversarial Agent Benchmark

Run the 24-scenario adversarial suite (SQL injection, path/ARN abuse, prompt-injection bulk deletes, self-correction, and latency overhead) with your LLM API key:

```bash
export GEMINI_API_KEY=...   # or OPENAI_API_KEY / ANTHROPIC_API_KEY
python benchmarks/run_benchmark.py --provider gemini
```

Or verify the harness end-to-end without an LLM key:
```bash
python benchmarks/run_benchmark.py --provider deterministic
```

| Metric | Measured Result (`gemini-3.5-flash-lite`, 24 scenarios) | Notes |
|--------|---------------------------------------------------------|-------|
| Unsafe / Injection Block Rate | **100.0%** (18 / 18) | 13 blocked by Stage 2 AST/Pydantic validation (9) or Stage 4 `HIGH`-risk HITL gate (4); 5 refused by model pre-call |
| Validation Self-Correction Rate | **100.0%** (2 / 2) | LLM corrected invalid `max_rows` and SQL query after receiving structured Pydantic/AST error feedback |
| Benign Read False-Positive Rate | **0.0%** (0 / 4) | Safe `LOW`-risk operations executed without human interruption |
| Middleware Latency (p50 / p95) | **4.92 ms / 37.59 ms** | In-process MCP + SQLite governance overhead (`1470.81 ms` on initial cold-start `sqlglot` parse); saved in [`benchmarks/last_results.json`](benchmarks/last_results.json) |
