"""Centralized canonical SHA-256 hash chaining and integrity verification."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

GENESIS_HASH = "0" * 64


def canonical_details_json(details: Optional[Dict[str, Any]]) -> str:
    """Single canonical JSON serializer for audit details."""
    return json.dumps(details or {}, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def canonical_record_payload(
    event_id: str,
    timestamp: str,
    event_type: str,
    investigation_id: Optional[str],
    agent_id: Optional[str],
    decision: Optional[str],
    summary: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Build the single deterministic canonical string hashed by SHA-256."""
    return json.dumps(
        {
            "event_id": str(event_id),
            "timestamp": str(timestamp),
            "event_type": str(event_type),
            "investigation_id": investigation_id or "",
            "agent_id": agent_id or "",
            "decision": decision or "",
            "summary": str(summary),
            "details_json": str(details_json),
            "prev_hash": str(prev_hash),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_entry_hash(
    event_id: str,
    timestamp: str,
    event_type: str,
    investigation_id: Optional[str],
    agent_id: Optional[str],
    decision: Optional[str],
    summary: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Compute deterministic SHA-256 hash linking this entry to prev_hash."""
    canonical = canonical_record_payload(
        event_id=event_id,
        timestamp=timestamp,
        event_type=event_type,
        investigation_id=investigation_id,
        agent_id=agent_id,
        decision=decision,
        summary=summary,
        details_json=details_json,
        prev_hash=prev_hash,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_chain(
    records: List[Dict[str, Any]],
) -> Tuple[bool, int, List[str], List[Dict[str, Any]]]:
    """Verify sequence continuity, prev_hash linking, and SHA-256 entry hashes.

    Returns (valid, total_checked, error_messages, structured_errors).
    """
    errors: List[str] = []
    structured_errors: List[Dict[str, Any]] = []

    if not records:
        return True, 0, errors, structured_errors

    expected_prev = GENESIS_HASH
    expected_seq = 1
    seen_seqs: set[int] = set()

    for idx, rec in enumerate(records):
        seq = rec.get("seq")
        event_id = rec.get("event_id", f"idx-{idx}")

        # 1. Sequence number validity, duplicate, and gap detection
        if seq is None or not isinstance(seq, int):
            msg = f"Record index {idx} ({event_id}): invalid or missing seq ({seq!r})"
            errors.append(msg)
            structured_errors.append(
                {"seq": seq, "event_id": event_id, "error_type": "invalid_sequence", "reason": msg}
            )
        else:
            if seq in seen_seqs:
                msg = f"Seq {seq} ({event_id}): duplicate sequence number detected"
                errors.append(msg)
                structured_errors.append(
                    {"seq": seq, "event_id": event_id, "error_type": "duplicate_sequence", "reason": msg}
                )
            seen_seqs.add(seq)

            if seq != expected_seq:
                if seq > expected_seq:
                    missing = list(range(expected_seq, seq))
                    msg = f"Seq {seq} ({event_id}): missing sequence number(s) {missing} before seq {seq}"
                    errors.append(msg)
                    structured_errors.append(
                        {"seq": seq, "event_id": event_id, "error_type": "missing_sequence", "reason": msg}
                    )
                elif seq < expected_seq:
                    msg = f"Seq {seq} ({event_id}): out-of-order sequence number (expected {expected_seq})"
                    errors.append(msg)
                    structured_errors.append(
                        {"seq": seq, "event_id": event_id, "error_type": "out_of_order_sequence", "reason": msg}
                    )
            expected_seq = seq + 1

        # 2. Previous hash link verification
        prev_hash = rec.get("prev_hash") or ""
        if prev_hash != expected_prev:
            msg = (
                f"Seq {seq} ({event_id}): prev_hash mismatch "
                f"(expected {expected_prev[:12]}..., got {prev_hash[:12]}...)"
            )
            errors.append(msg)
            structured_errors.append(
                {
                    "seq": seq,
                    "event_id": event_id,
                    "error_type": "prev_hash_mismatch",
                    "expected_prev_hash": expected_prev,
                    "actual_prev_hash": prev_hash,
                    "reason": msg,
                }
            )

        # 3. Current entry SHA-256 hash verification
        recomputed = compute_entry_hash(
            event_id=event_id,
            timestamp=rec.get("timestamp") or "",
            event_type=rec.get("event_type") or "",
            investigation_id=rec.get("investigation_id"),
            agent_id=rec.get("agent_id"),
            decision=rec.get("decision"),
            summary=rec.get("summary") or "",
            details_json=rec.get("details_json") or "{}",
            prev_hash=prev_hash,
        )
        actual_hash = rec.get("entry_hash") or ""
        if actual_hash != recomputed:
            msg = (
                f"Seq {seq} ({event_id}): entry_hash mismatch "
                f"(expected {recomputed[:12]}..., got {actual_hash[:12]}...)"
            )
            errors.append(msg)
            structured_errors.append(
                {
                    "seq": seq,
                    "event_id": event_id,
                    "error_type": "entry_hash_mismatch",
                    "expected_entry_hash": recomputed,
                    "actual_entry_hash": actual_hash,
                    "reason": msg,
                }
            )

        expected_prev = actual_hash

    return len(errors) == 0, len(records), errors, structured_errors
