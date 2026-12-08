# MCP Server with Human-in-the-Loop (HITL)

A production-grade **Model Context Protocol (MCP)** governance middleware that sits between an AI agent and external enterprise services (**GitHub, Notion, Slack, Databases, and AWS**). Every tool call passes through a **6-stage governance pipeline** before executing.

## 6-Stage Governance Pipeline

```
AI Agent (JSON-RPC tools/call)
   │
   ▼
1. Tool Exposure Layer      (FastMCP — 15 tools across 5 enterprise services)
   │
   ▼
2. Argument Validation      (Pydantic v2 + sqlglot AST SQL parser + path/ARN guards)
   │   └─ invalid ──► Structured validation error (agent self-corrects)
   ▼
3. Risk Classification      (YAML Policy Registry + contextual escalation + DB dry-run)
   │
   ▼
4. HITL Permission Gate     (Async state machine: PENDING → APPROVED | REJECTED | EXPIRED)
   │   ├─ LOW risk       ──► AUTO_APPROVED (immediate execution)
   │   └─ MODERATE/HIGH  ──► Paused (Authenticated Web Dashboard / Slack Block Kit / CLI)
   │                         Optional Redis Pub/Sub for multi-worker resolution
   ▼
5. Resilient Execution      (Adapters with 429/5xx backoff, separated RO/RW pools, safe errors)
   │
   ▼
6. Immutable Audit Log      (SHA-256 hash-chained SQLite or PostgreSQL + secret redaction + /metrics)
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
# MCP Streamable HTTP: http://127.0.0.1:8000/mcp
# Web HITL Dashboard:  http://127.0.0.1:8080
# Prometheus Metrics:  http://127.0.0.1:8080/metrics
```

## Exposed Tools (15 Tools Across 5 Services)

| Service | Tool | Base Risk | Contextual Escalation |
|---------|------|-----------|-----------------------|
| **GitHub** | `github_list_branches`, `github_get_repo_info`, `github_list_commits` | 🟢 LOW | — |
| **GitHub** | `github_create_issue` | 🟡 MODERATE | — |
| **GitHub** | `github_merge_pull_request` | 🔴 HIGH | — |
| **Database** | `database_list_tables`, `database_select` | 🟢 LOW | `environment=production` → 🔴 HIGH; `max_rows > 500` → 🟡 MODERATE |
| **Database** | `database_write` | 🟡 MODERATE | Server rollback dry-run > 10 rows or `environment=production` → 🔴 HIGH |
| **Notion** | `notion_read_page` | 🟢 LOW | — |
| **Notion** | `notion_append_block` | 🟡 MODERATE | — |
| **Slack** | `slack_list_channels` | 🟢 LOW | — |
| **Slack** | `slack_post_message` | 🟡 MODERATE | `is_announcement=true` or `#general` / `*announcement*` → 🔴 HIGH |
| **AWS** | `aws_list_s3_buckets` | 🟢 LOW | — |
| **AWS** | `aws_describe_ec2_instances` | 🟢 LOW | `environment=production` → 🟡 MODERATE |
| **AWS** | `aws_terminate_ec2_instance` | 🔴 HIGH | — |

## Hardening & Production Features

- **AST SQL Validation (`sqlglot`) + Dry-Run Verification:** Blocks stacked/CTE write injections at parse time and verifies true `UPDATE`/`DELETE` row impact inside a rolled-back transaction before risk triage.
- **Separate Read-Only / Read-Write Pools:** PostgreSQL mode uses separate `asyncpg` pools (`default_transaction_read_only=on` on reads); SQLite mode sets `PRAGMA query_only = ON`.
- **Tamper-Evident Hash-Chained Audit Log:** Every row links `prev_hash` → `entry_hash` (SHA-256), verifiable via `/api/audit/verify`.
- **Dashboard Bearer Auth & Metrics:** Set `DASHBOARD_AUTH_TOKEN` to lock down approval and audit APIs with constant-time token verification; scrape `/metrics` in Prometheus format.
- **Distributed Approvals:** Set `REDIS_URL` to store approval states in Redis and resolve across processes via Pub/Sub.
- **CI Pipeline:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs `pytest` across Python 3.11, 3.12, and 3.13.
