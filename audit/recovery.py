"""Forensic audit chain diagnostics and authorized checkpointing (non-destructive)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from audit.hash_chain import GENESIS_HASH, compute_entry_hash, verify_chain
from database.db import DatabaseManager


def diagnose_audit_chain(db: DatabaseManager) -> Dict[str, Any]:
    """Perform a read-only forensic diagnosis of audit_log without modifying any record.

    Distinguishes between:
    - concurrent_write_fork: entry_hash is valid for its stored prev_hash, and prev_hash
      matches an earlier record's entry_hash (typical of pre-fix concurrent inserts).
    - genuine_tampering: entry_hash does not match recomputed SHA-256 of record contents.
    - missing_or_out_of_order_seq: sequence gap or duplicate sequence number.
    """
    with db.connection() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT seq, event_id, timestamp, event_type, investigation_id, agent_id,
                       decision, summary, details_json, prev_hash, entry_hash
                FROM audit_log
                ORDER BY seq ASC
                """
            ).fetchall()
        ]

    valid, total, errors, structured_errors = verify_chain(rows)
    known_hashes = {GENESIS_HASH: 0}
    for r in rows:
        known_hashes[r["entry_hash"]] = r["seq"]

    classified: List[Dict[str, Any]] = []
    for err in structured_errors:
        etype = err["error_type"]
        seq = err.get("seq")
        rec = next((r for r in rows if r["seq"] == seq), None)
        if etype == "prev_hash_mismatch" and rec is not None:
            recomp = compute_entry_hash(
                rec["event_id"],
                rec["timestamp"],
                rec["event_type"],
                rec.get("investigation_id"),
                rec.get("agent_id"),
                rec.get("decision"),
                rec["summary"],
                rec["details_json"],
                rec["prev_hash"],
            )
            entry_self_valid = rec["entry_hash"] == recomp
            forked_from = known_hashes.get(rec["prev_hash"])
            cause = (
                "concurrent_write_fork"
                if entry_self_valid and forked_from is not None
                else "unknown_prev_hash_or_deleted_predecessor"
            )
            classified.append({**err, "likely_cause": cause, "forked_from_seq": forked_from})
        elif etype == "entry_hash_mismatch":
            classified.append({**err, "likely_cause": "genuine_record_tampering"})
        else:
            classified.append({**err, "likely_cause": etype})

    return {
        "valid": valid,
        "total_records": total,
        "error_count": len(errors),
        "affected_sequences": sorted({e["seq"] for e in structured_errors if e.get("seq") is not None}),
        "classified_errors": classified,
        "errors": errors,
        "historical_records_preserved": True,
    }


def create_recovery_checkpoint(db: DatabaseManager, authorized_by: str) -> Dict[str, Any]:
    """Record a forensic checkpoint in audit_checkpoints without altering audit_log."""
    diag = diagnose_audit_chain(db)
    checkpoint_id = f"CHK-{uuid.uuid4().hex[:10].upper()}"
    now = datetime.now(timezone.utc).isoformat()
    with db.connection() as conn:
        last = conn.execute(
            "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        last_seq = last["seq"] if last else 0
        last_hash = last["entry_hash"] if last else GENESIS_HASH
        conn.execute(
            """
            INSERT INTO audit_checkpoints
            (checkpoint_id, created_at, authorized_by, last_seq, last_entry_hash,
             chain_valid, error_count, diagnostic_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checkpoint_id,
                now,
                authorized_by,
                last_seq,
                last_hash,
                1 if diag["valid"] else 0,
                diag["error_count"],
                json.dumps(diag),
            ),
        )
    return {
        "checkpoint_id": checkpoint_id,
        "created_at": now,
        "authorized_by": authorized_by,
        "last_seq": last_seq,
        "last_entry_hash": last_hash,
        "chain_valid": diag["valid"],
        "error_count": diag["error_count"],
    }
