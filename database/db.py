"""SQLite database management with append-only audit log and atomic transaction support."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator, Optional

from config import get_settings


class DatabaseManager:
    """Thread-safe SQLite database manager for governance, simulation, and audit data."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or get_settings().resolved_db_path()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=20.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=10000;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def immediate_transaction(self) -> Iterator[sqlite3.Connection]:
        """Acquire a SQLite write lock immediately (BEGIN IMMEDIATE) before any SELECT.

        Prevents read-then-write race conditions when multiple threads or processes
        append to the hash-chained audit_log concurrently.
        """
        conn = sqlite3.connect(
            self.db_path,
            timeout=20.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("BEGIN IMMEDIATE;")
        try:
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Create all tables and append-only/chain-link triggers if they do not exist."""
        with self.connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sim_users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    full_name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    role TEXT NOT NULL,
                    privilege_level TEXT NOT NULL,
                    status TEXT NOT NULL,
                    mfa_enabled INTEGER NOT NULL DEFAULT 1,
                    last_login_ip TEXT,
                    last_login_at TEXT,
                    sessions_revoked_at TEXT,
                    is_simulated INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS sim_permissions (
                    perm_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    permission TEXT NOT NULL,
                    granted_by TEXT NOT NULL,
                    granted_at TEXT NOT NULL,
                    suspicious INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT '',
                    is_simulated INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS sim_devices (
                    device_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    owner_user_id TEXT NOT NULL,
                    os TEXT NOT NULL,
                    status TEXT NOT NULL,
                    security_posture TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    agent_version TEXT NOT NULL,
                    alerts_count INTEGER NOT NULL DEFAULT 0,
                    isolated INTEGER NOT NULL DEFAULT 0,
                    is_simulated INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS sim_auth_logs (
                    log_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    location TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    risk_hint TEXT NOT NULL,
                    raw_message TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS sim_security_alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS investigations (
                    investigation_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    target_user_id TEXT,
                    target_device_id TEXT,
                    scenario_id TEXT,
                    status TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    final_report_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS work_orders (
                    work_order_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidence_bundles (
                    bundle_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    work_order_id TEXT NOT NULL,
                    execution_status TEXT NOT NULL,
                    stop_reason TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    bundle_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_decisions (
                    decision_id TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    work_order_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    idempotency_key TEXT,
                    checks_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approval_requests (
                    approval_id TEXT PRIMARY KEY,
                    decision_id TEXT NOT NULL,
                    investigation_id TEXT NOT NULL,
                    work_order_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reviewer TEXT,
                    reviewer_notes TEXT,
                    execution_result_json TEXT,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                );

                CREATE TABLE IF NOT EXISTS action_idempotency (
                    idempotency_key TEXT PRIMARY KEY,
                    investigation_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_states (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_task TEXT NOT NULL,
                    investigation_id TEXT,
                    permissions_json TEXT NOT NULL,
                    tool_calls_used INTEGER NOT NULL DEFAULT 0,
                    max_tool_calls INTEGER NOT NULL DEFAULT 0,
                    retries_used INTEGER NOT NULL DEFAULT 0,
                    api_calls_used INTEGER NOT NULL DEFAULT 0,
                    latest_findings TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    investigation_id TEXT,
                    agent_id TEXT,
                    decision TEXT,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_checkpoints (
                    checkpoint_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    authorized_by TEXT NOT NULL,
                    last_seq INTEGER NOT NULL,
                    last_entry_hash TEXT NOT NULL,
                    chain_valid INTEGER NOT NULL,
                    error_count INTEGER NOT NULL,
                    diagnostic_json TEXT NOT NULL
                );

                CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
                BEFORE UPDATE ON audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'Audit log is append-only: updates are forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
                BEFORE DELETE ON audit_log
                BEGIN
                    SELECT RAISE(ABORT, 'Audit log is append-only: deletions are forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_audit_chain_link
                BEFORE INSERT ON audit_log
                BEGIN
                    SELECT CASE
                        WHEN NEW.prev_hash != COALESCE(
                            (SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1),
                            '0000000000000000000000000000000000000000000000000000000000000000'
                        )
                        THEN RAISE(ABORT, 'Audit chain broken: prev_hash does not match latest entry_hash')
                    END;
                END;
                """
            )
