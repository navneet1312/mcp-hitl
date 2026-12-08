-- Immutable Hash-Chained Audit Log Schema (SQLite / PostgreSQL compatible)
-- Each row links to the previous row via SHA-256 (prev_hash -> entry_hash)
-- so any post-hoc tampering or deletion is detectable via verify_integrity().

CREATE TABLE IF NOT EXISTS audit_log (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id        TEXT NOT NULL UNIQUE,
    approval_id       TEXT,
    timestamp         TEXT NOT NULL,
    tool_name         TEXT NOT NULL,
    arguments_json    TEXT NOT NULL,
    base_risk         TEXT NOT NULL,
    final_risk        TEXT NOT NULL,
    escalation_reason TEXT,
    approval_state    TEXT NOT NULL,
    approver_id       TEXT,
    result_status     TEXT NOT NULL,
    result_summary    TEXT,
    latency_ms        INTEGER NOT NULL,
    prev_hash         TEXT NOT NULL,
    entry_hash        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_audit_tool_name ON audit_log (tool_name);
CREATE INDEX IF NOT EXISTS idx_audit_final_risk ON audit_log (final_risk);
CREATE INDEX IF NOT EXISTS idx_audit_approval_state ON audit_log (approval_state);
