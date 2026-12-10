"""SHA-256 hash chaining utilities for tamper-evident audit records."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Tuple

GENESIS_HASH = "0" * 64


def compute_entry_hash(
    event_id: str,
    timestamp: str,
    event_type: str,
    investigation_id: str | None,
    agent_id: str | None,
    decision: str | None,
    summary: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash linking this entry to prev_hash."""
    canonical = json.dumps(
        {
            "event_id": event_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "investigation_id": investigation_id or "",
            "agent_id": agent_id or "",
            "decision": decision or "",
            "summary": summary,
            "details_json": details_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_chain(records: List[Dict[str, Any]]) -> Tuple[bool, int, List[str]]:
    """Verify hash-chain continuity and entry hashes across ordered audit records.

    Returns (valid, total_checked, errors).
    """
    errors: List[str] = []
    expected_prev = GENESIS_HASH

    for idx, rec in enumerate(records):
        if rec["prev_hash"] != expected_prev:
            errors.append(
                f"Seq {rec.get('seq', idx + 1)} ({rec['event_id']}): prev_hash mismatch "
                f"(expected {expected_prev[:12]}..., got {rec['prev_hash'][:12]}...)"
            )
        recomputed = compute_entry_hash(
            event_id=rec["event_id"],
            timestamp=rec["timestamp"],
            event_type=rec["event_type"],
            investigation_id=rec.get("investigation_id"),
            agent_id=rec.get("agent_id"),
            decision=rec.get("decision"),
            summary=rec["summary"],
            details_json=rec["details_json"],
            prev_hash=rec["prev_hash"],
        )
        if rec["entry_hash"] != recomputed:
            errors.append(
                f"Seq {rec.get('seq', idx + 1)} ({rec['event_id']}): entry_hash mismatch "
                f"(record tampered or corrupted)"
            )
        expected_prev = rec["entry_hash"]

    return len(errors) == 0, len(records), errors
