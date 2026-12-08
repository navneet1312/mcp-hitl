"""
FastAPI HITL Approval Queue, Audit Dashboard, Prometheus Metrics & Slack Webhook Server
=======================================================================================
Provides:
  - Interactive Web UI (GET /) for approving/rejecting suspended tool calls,
    verifying hash-chain audit integrity, and filtering the audit log.
  - JSON REST API (/api/pending, /api/pending/{id}/approve|reject, /api/audit,
    /api/audit/verify) with optional Bearer / X-API-Key auth via DASHBOARD_AUTH_TOKEN.
  - Prometheus metrics endpoint (GET /metrics).
  - Slack Interactive Messages callback (/slack/interactions) with HMAC verification.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from src.audit.logger import AuditLogger
from src.hitl.approval_manager import ApprovalManager
from src.hitl.slack_notifier import SlackApprovalNotifier

logger = logging.getLogger("mcp-hitl.web")


class DecisionPayload(BaseModel):
    reason: str = ""
    approver_id: str = "web_operator"


def create_dashboard_app(
    approval_manager: ApprovalManager,
    audit_logger: AuditLogger,
    slack_notifier: SlackApprovalNotifier | None = None,
    auth_token: str | None = None,
) -> FastAPI:
    """Factory creating the FastAPI dashboard, metrics & webhook application."""
    app = FastAPI(
        title="MCP HITL Governance Dashboard",
        description="Real-time Human-in-the-Loop approval queue and tamper-evident audit viewer",
        version="0.3.0",
    )
    slack = slack_notifier or getattr(approval_manager, "_slack", None) or SlackApprovalNotifier()
    configured_token = auth_token if auth_token is not None else os.getenv("DASHBOARD_AUTH_TOKEN", "").strip()

    async def require_auth(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
        x_operator_id: str | None = Header(default=None),
    ) -> str | None:
        """Enforce constant-time Bearer / X-API-Key auth when DASHBOARD_AUTH_TOKEN is set."""
        if not configured_token:
            return None
        supplied = ""
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        elif x_api_key:
            supplied = x_api_key.strip()

        if not supplied or not hmac.compare_digest(supplied, configured_token):
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: valid Bearer token or X-API-Key required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return (x_operator_id or "authenticated_operator").strip()

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        return _DASHBOARD_HTML

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        pending = await approval_manager.list_pending_dicts()
        return {
            "status": "ok",
            "hitl_mode": approval_manager.mode,
            "state_backend": approval_manager.state_backend,
            "pending_count": len(pending),
            "slack_configured": slack.is_configured,
            "slack_webhook_enabled": bool(slack._signing_secret and "your_" not in slack._signing_secret),
            "auth_enabled": bool(configured_token),
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    async def prometheus_metrics() -> str:
        stats = await audit_logger.stats()
        pending = await approval_manager.list_pending_dicts()
        pending_count = len(pending)
        lines = [
            "# HELP hitl_tool_calls_total Total governed tool calls recorded in audit log.",
            "# TYPE hitl_tool_calls_total counter",
            f"hitl_tool_calls_total {stats['total_calls']}",
            "# HELP hitl_approvals_pending Current number of tool calls awaiting human approval.",
            "# TYPE hitl_approvals_pending gauge",
            f"hitl_approvals_pending {pending_count}",
            "# HELP hitl_calls_by_decision_total Governed tool calls grouped by approval decision.",
            "# TYPE hitl_calls_by_decision_total counter",
            f'hitl_calls_by_decision_total{{decision="AUTO_APPROVED"}} {stats["auto_approved"]}',
            f'hitl_calls_by_decision_total{{decision="APPROVED"}} {stats["human_approved"]}',
            f'hitl_calls_by_decision_total{{decision="REJECTED"}} {stats["rejected"]}',
            f'hitl_calls_by_decision_total{{decision="EXPIRED"}} {stats["expired"]}',
            "# HELP hitl_calls_by_risk_total Governed tool calls grouped by final risk tier.",
            "# TYPE hitl_calls_by_risk_total counter",
            f'hitl_calls_by_risk_total{{risk="LOW"}} {stats["low_risk"]}',
            f'hitl_calls_by_risk_total{{risk="MODERATE"}} {stats["moderate_risk"]}',
            f'hitl_calls_by_risk_total{{risk="HIGH"}} {stats["high_risk"]}',
            "# HELP hitl_avg_latency_ms Average governance pipeline latency in milliseconds.",
            "# TYPE hitl_avg_latency_ms gauge",
            f"hitl_avg_latency_ms {stats['avg_latency_ms']}",
        ]
        return "\n".join(lines) + "\n"

    @app.get("/api/pending")
    async def list_pending(_: str | None = Depends(require_auth)) -> dict[str, Any]:
        pending = await approval_manager.list_pending_dicts()
        recent_requests = await approval_manager.list_recent_dicts(20)
        return {"pending": pending, "recent": recent_requests}

    @app.post("/api/pending/{approval_id}/approve")
    async def approve_request(
        approval_id: str,
        body: DecisionPayload | None = None,
        verified_operator: str | None = Depends(require_auth),
    ) -> dict[str, Any]:
        payload = body or DecisionPayload()
        approver = verified_operator or payload.approver_id or "web_operator"
        ok = await approval_manager.resolve(
            approval_id,
            approved=True,
            reason=payload.reason,
            approver_id=approver,
        )
        if not ok:
            raise HTTPException(status_code=404, detail=f"Pending approval '{approval_id}' not found or already resolved.")
        return {"ok": True, "approval_id": approval_id, "decision": "APPROVED", "approver_id": approver}

    @app.post("/api/pending/{approval_id}/reject")
    async def reject_request(
        approval_id: str,
        body: DecisionPayload | None = None,
        verified_operator: str | None = Depends(require_auth),
    ) -> dict[str, Any]:
        payload = body or DecisionPayload()
        approver = verified_operator or payload.approver_id or "web_operator"
        ok = await approval_manager.resolve(
            approval_id,
            approved=False,
            reason=payload.reason or "Rejected via Web Dashboard.",
            approver_id=approver,
        )
        if not ok:
            raise HTTPException(status_code=404, detail=f"Pending approval '{approval_id}' not found or already resolved.")
        return {"ok": True, "approval_id": approval_id, "decision": "REJECTED", "approver_id": approver}

    @app.get("/api/audit")
    async def get_audit_log(
        limit: int = 50,
        risk_tier: str | None = None,
        approval_state: str | None = None,
        tool_name: str | None = None,
        _: str | None = Depends(require_auth),
    ) -> dict[str, Any]:
        records = await audit_logger.recent(
            limit=min(max(limit, 1), 500),
            risk_tier=risk_tier or None,
            approval_state=approval_state or None,
            tool_name=tool_name or None,
        )
        stats = await audit_logger.stats()
        return {"records": records, "stats": stats}

    @app.get("/api/audit/verify")
    async def verify_audit_chain(_: str | None = Depends(require_auth)) -> dict[str, Any]:
        return await audit_logger.verify_integrity()

    @app.post("/slack/interactions")
    async def slack_interactions(request: Request) -> dict[str, Any]:
        """Handle Slack Block Kit button clicks (fail-closed if signing secret unset)."""
        if not slack._signing_secret or "your_" in slack._signing_secret:
            raise HTTPException(
                status_code=503,
                detail="Slack webhook disabled: SLACK_SIGNING_SECRET is not configured.",
            )

        raw_body = await request.body()
        ts = request.headers.get("X-Slack-Request-Timestamp", "")
        sig = request.headers.get("X-Slack-Signature", "")
        if not slack.verify_signature(ts, sig, raw_body):
            raise HTTPException(status_code=401, detail="Invalid Slack signature.")

        form = await request.form()
        raw_payload = form.get("payload")
        if not raw_payload:
            raise HTTPException(status_code=400, detail="Missing Slack payload.")

        payload = json.loads(str(raw_payload))
        actions = payload.get("actions", [])
        if not actions:
            raise HTTPException(status_code=400, detail="No actions in Slack payload.")

        action = actions[0]
        action_id = action.get("action_id")
        approval_id = action.get("value", "")
        user = payload.get("user", {}).get("username") or payload.get("user", {}).get("id") or "slack_user"

        approved = action_id == "hitl_approve"
        reason = f"{'Approved' if approved else 'Rejected'} in Slack by @{user}."
        ok = await approval_manager.resolve(
            approval_id,
            approved=approved,
            reason=reason,
            approver_id=f"slack:{user}",
        )
        if not ok:
            return {
                "replace_original": False,
                "text": f"Approval `{approval_id}` is no longer pending (already resolved or expired).",
            }
        status_label = "APPROVED" if approved else "REJECTED"
        return {
            "replace_original": True,
            "text": f"*{status_label}* by @{user} (Approval ID: `{approval_id}`)",
        }

    return app


_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>MCP HITL Governance Dashboard</title>
  <style>
    :root {
      --bg: #0b1020; --panel: #131a2e; --panel-alt: #1a2340;
      --border: #263253; --text: #e6ecff; --muted: #93a3c7;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.5;
    }
    .container { max-width: 1200px; margin: 0 auto; padding: 24px; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; margin-bottom: 20px; padding-bottom: 16px; border-bottom: 1px solid var(--border);
    }
    h1 { margin: 0; font-size: 1.5rem; }
    .subtitle { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .pill {
      display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
      border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: var(--panel-alt);
      border: 1px solid var(--border);
    }
    .auth-bar {
      display: none; background: var(--panel); border: 1px solid #f59e0b66; border-radius: 10px;
      padding: 12px 16px; margin-bottom: 18px; gap: 10px; align-items: center; flex-wrap: wrap;
    }
    .stats-grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 14px; margin-bottom: 24px;
    }
    .stat-card {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
    }
    .stat-label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }
    .stat-value { font-size: 1.8rem; font-weight: 700; margin-top: 6px; }
    section {
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
      padding: 20px; margin-bottom: 24px;
    }
    section h2 { margin: 0 0 14px 0; font-size: 1.15rem; display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
    .pending-card {
      background: var(--panel-alt); border: 1px solid var(--border); border-radius: 10px;
      padding: 16px; margin-bottom: 12px;
    }
    .pending-header {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;
    }
    .badge {
      padding: 2px 9px; border-radius: 999px; font-size: 0.74rem; font-weight: 700;
      letter-spacing: 0.03em; display: inline-block;
    }
    .badge-LOW { background: rgba(34,197,94,0.16); color: #4ade80; border: 1px solid rgba(34,197,94,0.4); }
    .badge-MODERATE { background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4); }
    .badge-HIGH { background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.4); }
    .badge-APPROVED, .badge-AUTO_APPROVED, .badge-SUCCESS { background: rgba(34,197,94,0.15); color: #4ade80; }
    .badge-REJECTED, .badge-EXPIRED, .badge-ERROR { background: rgba(239,68,68,0.15); color: #f87171; }
    pre {
      background: #090d1a; border: 1px solid var(--border); border-radius: 8px;
      padding: 10px; overflow-x: auto; font-size: 0.82rem; color: #cbd5f5;
    }
    .actions-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 10px; }
    input[type="text"], input[type="password"], select {
      background: #090d1a; color: var(--text); border: 1px solid var(--border);
      border-radius: 8px; padding: 8px 10px; font-size: 0.88rem;
    }
    input[type="text"] { flex: 1; min-width: 220px; }
    button {
      border: none; border-radius: 8px; padding: 8px 14px; font-weight: 600;
      cursor: pointer; font-size: 0.88rem;
    }
    .btn-approve { background: #16a34a; color: white; }
    .btn-reject { background: #dc2626; color: white; }
    .btn-secondary { background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); }
    .filters { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
    .empty { color: var(--muted); font-style: italic; padding: 12px 0; }
    .escalation { color: #fbbf24; font-size: 0.85rem; margin-top: 6px; }
    code { color: #a5b4fc; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>🛡️ MCP Human-in-the-Loop Governance Dashboard</h1>
        <div class="subtitle">Live approval queue &amp; tamper-evident SHA-256 hash-chained audit trail</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <span class="pill" id="mode-pill">Mode: …</span>
        <span class="pill" id="store-pill">Store: …</span>
        <span class="pill" id="auth-pill">Auth: …</span>
        <span class="pill" id="pending-pill">Pending: 0</span>
      </div>
    </header>

    <div class="auth-bar" id="auth-bar">
      <strong style="color:#fbbf24;">🔒 Dashboard Token Required:</strong>
      <input type="password" id="token-input" placeholder="Enter DASHBOARD_AUTH_TOKEN…" />
      <button class="btn-secondary" onclick="saveToken()">Unlock</button>
      <span id="auth-msg" style="font-size:0.84rem;color:var(--muted);"></span>
    </div>

    <div class="stats-grid">
      <div class="stat-card"><div class="stat-label">Total Calls</div><div class="stat-value" id="stat-total">0</div></div>
      <div class="stat-card"><div class="stat-label">Auto-Approved</div><div class="stat-value" id="stat-auto">0</div></div>
      <div class="stat-card"><div class="stat-label">Human Approved</div><div class="stat-value" id="stat-human">0</div></div>
      <div class="stat-card"><div class="stat-label">Rejected / Expired</div><div class="stat-value" id="stat-rejected">0</div></div>
      <div class="stat-card"><div class="stat-label">Avg Latency</div><div class="stat-value" id="stat-latency">0 ms</div></div>
    </div>

    <section>
      <h2><span>⏳ Pending Human Approvals</span></h2>
      <div id="pending-list"><div class="empty">No pending approvals. Low-risk tool calls execute automatically.</div></div>
    </section>

    <section>
      <h2>
        <span>📜 Immutable Audit Log</span>
        <span style="display:flex;align-items:center;gap:8px;">
          <span id="chain-status" style="font-size:0.84rem;color:var(--muted);"></span>
          <button class="btn-secondary" onclick="verifyChain()">Verify Hash Chain</button>
        </span>
      </h2>
      <div class="filters">
        <input type="text" id="filter-tool" placeholder="Filter by tool name (e.g. database_write)…" />
        <select id="filter-risk">
          <option value="">All Risk Tiers</option>
          <option value="LOW">LOW</option>
          <option value="MODERATE">MODERATE</option>
          <option value="HIGH">HIGH</option>
        </select>
        <select id="filter-state">
          <option value="">All Approval States</option>
          <option value="AUTO_APPROVED">AUTO_APPROVED</option>
          <option value="APPROVED">APPROVED</option>
          <option value="REJECTED">REJECTED</option>
          <option value="EXPIRED">EXPIRED</option>
        </select>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Tool</th>
              <th>Risk</th>
              <th>Decision</th>
              <th>Outcome</th>
              <th>Latency</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody id="audit-body">
            <tr><td colspan="7" class="empty">Loading audit records…</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    function authHeaders() {
      const tok = sessionStorage.getItem('hitl_token') || '';
      return tok ? { 'Authorization': 'Bearer ' + tok } : {};
    }
    function saveToken() {
      const tok = document.getElementById('token-input').value.trim();
      sessionStorage.setItem('hitl_token', tok);
      document.getElementById('auth-msg').textContent = '';
      refreshAll();
    }

    async function decide(id, action) {
      const reasonInput = document.getElementById('reason-' + id);
      const reason = reasonInput ? reasonInput.value : '';
      await fetch(`/api/pending/${encodeURIComponent(id)}/${action}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ reason, approver_id: 'web_operator' })
      });
      await refreshAll();
    }

    async function verifyChain() {
      const res = await fetch('/api/audit/verify', { headers: authHeaders() });
      const el = document.getElementById('chain-status');
      if (!res.ok) { el.textContent = 'Auth required'; return; }
      const d = await res.json();
      el.textContent = d.valid ? `✅ Valid (${d.checked_rows} rows)` : `❌ Tampered at row ${d.broken_at_id}`;
    }

    async function refreshPending() {
      const hRes = await fetch('/api/health');
      const health = await hRes.json();
      document.getElementById('mode-pill').textContent = `Mode: ${health.hitl_mode}`;
      document.getElementById('store-pill').textContent = `Store: ${health.state_backend}`;
      document.getElementById('auth-pill').textContent = `Auth: ${health.auth_enabled ? 'protected' : 'open (dev)'}`;
      document.getElementById('auth-bar').style.display = health.auth_enabled ? 'flex' : 'none';

      const pRes = await fetch('/api/pending', { headers: authHeaders() });
      if (pRes.status === 401) {
        document.getElementById('auth-msg').textContent = 'Invalid or missing token';
        return;
      }
      const data = await pRes.json();
      document.getElementById('pending-pill').textContent = `Pending: ${data.pending.length}`;

      const container = document.getElementById('pending-list');
      if (!data.pending.length) {
        container.innerHTML = '<div class="empty">No pending approvals. Low-risk tool calls execute automatically.</div>';
        return;
      }
      container.innerHTML = data.pending.map(item => `
        <div class="pending-card">
          <div class="pending-header">
            <div>
              <strong><code>${esc(item.tool_name)}</code></strong>
              <span style="color:var(--muted);font-size:0.82rem;margin-left:8px;">ID: ${esc(item.approval_id)}</span>
            </div>
            <span class="badge badge-${esc(item.risk_tier)}">${esc(item.risk_tier)} RISK</span>
          </div>
          <div style="color:var(--muted);font-size:0.88rem;margin-top:4px;">${esc(item.description)}</div>
          ${item.escalation_reason ? `<div class="escalation">⬆️ Escalated from ${esc(item.base_risk)}: ${esc(item.escalation_reason)}</div>` : ''}
          <pre>${esc(JSON.stringify(item.arguments, null, 2))}</pre>
          <div class="actions-row">
            <input type="text" id="reason-${esc(item.approval_id)}" placeholder="Optional approval/rejection reason…" />
            <button class="btn-approve" onclick="decide('${esc(item.approval_id)}', 'approve')">Approve</button>
            <button class="btn-reject" onclick="decide('${esc(item.approval_id)}', 'reject')">Reject</button>
          </div>
        </div>
      `).join('');
    }

    async function refreshAudit() {
      const tool = document.getElementById('filter-tool').value.trim();
      const risk = document.getElementById('filter-risk').value;
      const state = document.getElementById('filter-state').value;
      const qs = new URLSearchParams({ limit: '50' });
      if (tool) qs.set('tool_name', tool);
      if (risk) qs.set('risk_tier', risk);
      if (state) qs.set('approval_state', state);

      const res = await fetch('/api/audit?' + qs.toString(), { headers: authHeaders() });
      if (!res.ok) return;
      const data = await res.json();
      const s = data.stats || {};
      document.getElementById('stat-total').textContent = s.total_calls ?? 0;
      document.getElementById('stat-auto').textContent = s.auto_approved ?? 0;
      document.getElementById('stat-human').textContent = s.human_approved ?? 0;
      document.getElementById('stat-rejected').textContent = (s.rejected ?? 0) + (s.expired ?? 0);
      document.getElementById('stat-latency').textContent = `${s.avg_latency_ms ?? 0} ms`;

      const tbody = document.getElementById('audit-body');
      if (!data.records.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty">No audit records match the current filters.</td></tr>';
        return;
      }
      tbody.innerHTML = data.records.map(r => `
        <tr>
          <td style="white-space:nowrap;color:var(--muted);">${esc((r.timestamp || '').replace('T',' ').slice(0,19))}</td>
          <td><code>${esc(r.tool_name)}</code></td>
          <td><span class="badge badge-${esc(r.final_risk)}">${esc(r.final_risk)}</span></td>
          <td><span class="badge badge-${esc(r.approval_state)}">${esc(r.approval_state)}</span></td>
          <td><span class="badge badge-${esc(r.result_status)}">${esc(r.result_status)}</span></td>
          <td>${esc(r.latency_ms)} ms</td>
          <td style="max-width:340px;">
            <div style="font-size:0.8rem;color:var(--muted);">${esc(r.result_summary)}</div>
            <details style="margin-top:4px;"><summary style="cursor:pointer;font-size:0.78rem;color:#a5b4fc;">Arguments &amp; Hash</summary><pre>${esc(r.arguments_json)}\nhash: ${esc((r.entry_hash || '').slice(0, 16))}…</pre></details>
          </td>
        </tr>
      `).join('');
    }

    async function refreshAll() {
      try { await Promise.all([refreshPending(), refreshAudit()]); } catch (e) { console.error(e); }
    }

    ['filter-tool', 'filter-risk', 'filter-state'].forEach(id => {
      document.getElementById(id).addEventListener('input', refreshAudit);
      document.getElementById(id).addEventListener('change', refreshAudit);
    });
    refreshAll();
    setInterval(refreshAll, 1500);
  </script>
</body>
</html>
"""
