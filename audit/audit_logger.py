"""Append-only SQLite audit logger with atomic BEGIN IMMEDIATE locking and hash chaining.

Notice: No update or delete methods exist on this class, and the database
schema enforces append-only semantics via SQLite BEFORE UPDATE/DELETE triggers
plus BEFORE INSERT chain-link validation.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from audit.hash_chain import (
    GENESIS_HASH,
    canonical_details_json,
    compute_entry_hash,
    verify_chain,
)
from database.db import DatabaseManager

_SECRET_PATTERN = re.compile(
    r"(sk-[A-Za-z0-9_\-]{12,}|Bearer\s+[A-Za-z0-9._\-]+|api_key['\"]?\s*[:=]\s*['\"][^'\"]+['\"])",
    re.IGNORECASE,
)

# Per-database-path reentrant lock to prevent in-process multi-thread race conditions
_DB_LOCKS_GUARD = threading.Lock()
_DB_LOCKS: Dict[str, threading.RLock] = {}


def _get_db_lock(db_path: str) -> threading.RLock:
    resolved = str(Path(db_path).resolve()) if db_path != ":memory:" else ":memory:"
    with _DB_LOCKS_GUARD:
        if resolved not in _DB_LOCKS:
            _DB_LOCKS[resolved] = threading.RLock()
        return _DB_LOCKS[resolved]


def _redact_secrets(value: Any) -> Any:
    """Recursively mask credential-like substrings before writing to audit log."""
    if isinstance(value, str):
        return _SECRET_PATTERN.sub("[REDACTED_SECRET]", value)
    if isinstance(value, dict):
        return {
            k: (
                "[REDACTED_SECRET]"
                if any(s in str(k).lower() for s in ("api_key", "secret", "password", "token"))
                else _redact_secrets(v)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_secrets(item) for item in value]
    return value


class AuditLogger:
    """Permanent append-only audit log manager with concurrency-safe hash chaining."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self._lock = _get_db_lock(db.db_path)

    def log_event(
        self,
        event_type: str,
        summary: str,
        details: Optional[Dict[str, Any]] = None,
        investigation_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        decision: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Atomically append a single tamper-evident record to the audit log."""
        event_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        timestamp = datetime.now(timezone.utc).isoformat()
        safe_summary = _redact_secrets(summary)
        safe_details = _redact_secrets(details or {})
        details_json = canonical_details_json(safe_details)

        with self._lock:
            max_attempts = 6
            for attempt in range(max_attempts):
                try:
                    with self.db.immediate_transaction() as conn:
                        last = conn.execute(
                            "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
                        ).fetchone()
                        prev_hash = last["entry_hash"] if last else GENESIS_HASH

                        entry_hash = compute_entry_hash(
                            event_id=event_id,
                            timestamp=timestamp,
                            event_type=event_type,
                            investigation_id=investigation_id,
                            agent_id=agent_id,
                            decision=decision,
                            summary=safe_summary,
                            details_json=details_json,
                            prev_hash=prev_hash,
                        )

                        conn.execute(
                            """
                            INSERT INTO audit_log
                            (event_id, timestamp, event_type, investigation_id, agent_id, decision,
                             summary, details_json, prev_hash, entry_hash)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                event_id,
                                timestamp,
                                event_type,
                                investigation_id,
                                agent_id,
                                decision,
                                safe_summary,
                                details_json,
                                prev_hash,
                                entry_hash,
                            ),
                        )
                        seq = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() and attempt < max_attempts - 1:
                        time.sleep(0.05 * (2**attempt))
                        continue
                    raise

        return {
            "seq": seq,
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "investigation_id": investigation_id,
            "agent_id": agent_id,
            "decision": decision,
            "summary": safe_summary,
            "details": safe_details,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def query_events(
        self,
        event_type: Optional[str] = None,
        investigation_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        decision: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """Search and filter immutable audit records (newest first)."""
        clauses: List[str] = []
        params: List[Any] = []

        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if investigation_id:
            clauses.append("investigation_id = ?")
            params.append(investigation_id)
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if search:
            clauses.append("(summary LIKE ? OR details_json LIKE ? OR event_id LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT seq, event_id, timestamp, event_type, investigation_id, agent_id,
                   decision, summary, details_json, prev_hash, entry_hash
            FROM audit_log
            {where_sql}
            ORDER BY seq DESC
            LIMIT ?
        """
        params.append(limit)

        with self.db.connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "seq": row["seq"],
                    "event_id": row["event_id"],
                    "timestamp": row["timestamp"],
                    "event_type": row["event_type"],
                    "investigation_id": row["investigation_id"],
                    "agent_id": row["agent_id"],
                    "decision": row["decision"],
                    "summary": row["summary"],
                    "details": json.loads(row["details_json"]),
                    "prev_hash": row["prev_hash"],
                    "entry_hash": row["entry_hash"],
                }
            )
        return results

    def verify_integrity(self) -> Dict[str, Any]:
        """Verify the entire audit log hash chain from genesis to latest record."""
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp, event_type, investigation_id, agent_id,
                       decision, summary, details_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq ASC
                """
            ).fetchall()

        records = [dict(r) for r in rows]
        valid, total_checked, errors, structured_errors = verify_chain(records)
        return {
            "valid": valid,
            "total_records": total_checked,
            "error_count": len(errors),
            "errors": errors,
            "structured_errors": structured_errors,
            "latest_hash": records[-1]["entry_hash"] if records else GENESIS_HASH,
        }
