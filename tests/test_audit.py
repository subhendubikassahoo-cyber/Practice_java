"""Comprehensive 12-scenario test suite for append-only SHA-256 hash-chained audit logs."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from audit.audit_logger import AuditLogger
from audit.hash_chain import GENESIS_HASH, compute_entry_hash, verify_chain
from audit.recovery import create_recovery_checkpoint, diagnose_audit_chain
from core.orchestrator import GovernanceOrchestrator
from database.db import DatabaseManager


def test_1_normal_audit_record_insertion(orchestrator: GovernanceOrchestrator) -> None:
    rec = orchestrator.audit.log_event("NORMAL_EVENT", "Single audit entry", {"ok": True})
    assert rec["seq"] == 1
    assert rec["prev_hash"] == GENESIS_HASH
    integrity = orchestrator.audit.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 1


def test_2_multiple_consecutive_audit_insertions(orchestrator: GovernanceOrchestrator) -> None:
    r1 = orchestrator.audit.log_event("STEP_1", "First", {"n": 1})
    r2 = orchestrator.audit.log_event("STEP_2", "Second", {"n": 2})
    r3 = orchestrator.audit.log_event("STEP_3", "Third", {"n": 3})
    assert r2["prev_hash"] == r1["entry_hash"]
    assert r3["prev_hash"] == r2["entry_hash"]
    integrity = orchestrator.audit.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 3


def test_3_historical_record_modification_blocked_and_detected(
    orchestrator: GovernanceOrchestrator,
) -> None:
    e1 = orchestrator.audit.log_event("IMMUTABLE_1", "Original summary", {"a": 1})
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with orchestrator.db.connection() as conn:
            conn.execute("UPDATE audit_log SET summary = 'tampered' WHERE seq = 1")

    tampered = [
        {
            "seq": e1["seq"],
            "event_id": e1["event_id"],
            "timestamp": e1["timestamp"],
            "event_type": e1["event_type"],
            "investigation_id": e1["investigation_id"],
            "agent_id": e1["agent_id"],
            "decision": e1["decision"],
            "summary": "FORGED_SUMMARY",
            "details_json": '{"a":1}',
            "prev_hash": e1["prev_hash"],
            "entry_hash": e1["entry_hash"],
        }
    ]
    valid, _, errors, structured = verify_chain(tampered)
    assert valid is False
    assert any(e["error_type"] == "entry_hash_mismatch" for e in structured)
    assert len(errors) >= 1


def test_4_historical_record_deletion_blocked_and_detected(
    orchestrator: GovernanceOrchestrator,
) -> None:
    e1 = orchestrator.audit.log_event("DEL_1", "Record 1", {})
    e2 = orchestrator.audit.log_event("DEL_2", "Record 2", {})
    e3 = orchestrator.audit.log_event("DEL_3", "Record 3", {})

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with orchestrator.db.connection() as conn:
            conn.execute("DELETE FROM audit_log WHERE seq = 2")

    # Simulate record 2 missing from chain
    after_delete = [
        {
            "seq": e1["seq"],
            "event_id": e1["event_id"],
            "timestamp": e1["timestamp"],
            "event_type": e1["event_type"],
            "investigation_id": e1["investigation_id"],
            "agent_id": e1["agent_id"],
            "decision": e1["decision"],
            "summary": e1["summary"],
            "details_json": "{}",
            "prev_hash": e1["prev_hash"],
            "entry_hash": e1["entry_hash"],
        },
        {
            "seq": e3["seq"],
            "event_id": e3["event_id"],
            "timestamp": e3["timestamp"],
            "event_type": e3["event_type"],
            "investigation_id": e3["investigation_id"],
            "agent_id": e3["agent_id"],
            "decision": e3["decision"],
            "summary": e3["summary"],
            "details_json": "{}",
            "prev_hash": e3["prev_hash"],
            "entry_hash": e3["entry_hash"],
        },
    ]
    valid, _, _, structured = verify_chain(after_delete)
    assert valid is False
    types = {e["error_type"] for e in structured}
    assert "missing_sequence" in types
    assert "prev_hash_mismatch" in types


def test_5_previous_hash_modification_detected() -> None:
    h1 = compute_entry_hash("E1", "2026-01-01T00:00:00Z", "T", None, None, None, "S1", "{}", GENESIS_HASH)
    h2 = compute_entry_hash("E2", "2026-01-01T00:00:01Z", "T", None, None, None, "S2", "{}", h1)
    records = [
        {
            "seq": 1, "event_id": "E1", "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S1", "details_json": "{}", "prev_hash": GENESIS_HASH, "entry_hash": h1,
        },
        {
            "seq": 2, "event_id": "E2", "timestamp": "2026-01-01T00:00:01Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S2", "details_json": "{}", "prev_hash": "f" * 64, "entry_hash": h2,
        },
    ]
    valid, _, _, structured = verify_chain(records)
    assert valid is False
    assert any(e["error_type"] == "prev_hash_mismatch" and e["seq"] == 2 for e in structured)


def test_6_current_hash_modification_detected() -> None:
    h1 = compute_entry_hash("E1", "2026-01-01T00:00:00Z", "T", None, None, None, "S1", "{}", GENESIS_HASH)
    records = [
        {
            "seq": 1, "event_id": "E1", "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S1", "details_json": "{}", "prev_hash": GENESIS_HASH, "entry_hash": "a" * 64,
        }
    ]
    assert h1 != "a" * 64
    valid, _, _, structured = verify_chain(records)
    assert valid is False
    assert any(e["error_type"] == "entry_hash_mismatch" and e["seq"] == 1 for e in structured)


def test_7_missing_sequence_numbers_detected() -> None:
    h1 = compute_entry_hash("E1", "2026-01-01T00:00:00Z", "T", None, None, None, "S1", "{}", GENESIS_HASH)
    h2 = compute_entry_hash("E2", "2026-01-01T00:00:01Z", "T", None, None, None, "S2", "{}", h1)
    records = [
        {
            "seq": 1, "event_id": "E1", "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S1", "details_json": "{}", "prev_hash": GENESIS_HASH, "entry_hash": h1,
        },
        {
            "seq": 3, "event_id": "E2", "timestamp": "2026-01-01T00:00:01Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S2", "details_json": "{}", "prev_hash": h1, "entry_hash": h2,
        },
    ]
    valid, _, _, structured = verify_chain(records)
    assert valid is False
    assert any(e["error_type"] == "missing_sequence" for e in structured)


def test_8_duplicate_sequence_numbers_detected() -> None:
    h1 = compute_entry_hash("E1", "2026-01-01T00:00:00Z", "T", None, None, None, "S1", "{}", GENESIS_HASH)
    h2 = compute_entry_hash("E2", "2026-01-01T00:00:01Z", "T", None, None, None, "S2", "{}", h1)
    records = [
        {
            "seq": 1, "event_id": "E1", "timestamp": "2026-01-01T00:00:00Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S1", "details_json": "{}", "prev_hash": GENESIS_HASH, "entry_hash": h1,
        },
        {
            "seq": 1, "event_id": "E2", "timestamp": "2026-01-01T00:00:01Z",
            "event_type": "T", "investigation_id": None, "agent_id": None, "decision": None,
            "summary": "S2", "details_json": "{}", "prev_hash": h1, "entry_hash": h2,
        },
    ]
    valid, _, _, structured = verify_chain(records)
    assert valid is False
    assert any(e["error_type"] == "duplicate_sequence" for e in structured)


def test_9_concurrent_audit_insertions_maintain_valid_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "concurrent_audit.db"
    db = DatabaseManager(db_path=str(db_file))
    db.initialize()
    logger = AuditLogger(db)

    def worker(idx: int) -> None:
        logger.log_event(
            event_type="CONCURRENT_EVENT",
            summary=f"Concurrent worker event {idx}",
            details={"worker": idx},
            agent_id="log_agent",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(80)))

    integrity = logger.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 80
    assert integrity["errors"] == []


def test_10_database_restart_and_verification(tmp_path: Path) -> None:
    db_file = tmp_path / "restart_audit.db"
    orch1 = GovernanceOrchestrator(db_path=str(db_file))
    orch1.audit.log_event("PRE_RESTART", "Before restart", {"phase": 1})
    del orch1

    # Simulate process/database restart by opening a fresh orchestrator on the same SQLite file
    orch2 = GovernanceOrchestrator(db_path=str(db_file))
    orch2.audit.log_event("POST_RESTART", "After restart", {"phase": 2})
    integrity = orch2.audit.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 2


def test_11_empty_database_verification(tmp_path: Path) -> None:
    db_file = tmp_path / "empty_audit.db"
    db = DatabaseManager(db_path=str(db_file))
    db.initialize()
    logger = AuditLogger(db)
    integrity = logger.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 0
    assert integrity["errors"] == []
    assert integrity["latest_hash"] == GENESIS_HASH


def test_12_large_audit_history_verification(tmp_path: Path) -> None:
    db_file = tmp_path / "large_audit.db"
    db = DatabaseManager(db_path=str(db_file))
    db.initialize()
    logger = AuditLogger(db)

    for i in range(300):
        logger.log_event("BULK_EVENT", f"Bulk record {i}", {"idx": i})

    integrity = logger.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 300
    assert integrity["errors"] == []

    diag = diagnose_audit_chain(db)
    assert diag["valid"] is True
    chk = create_recovery_checkpoint(db, authorized_by="security_architect")
    assert chk["last_seq"] == 300
    assert chk["chain_valid"] is True
