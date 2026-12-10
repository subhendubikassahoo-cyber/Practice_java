"""Append-only audit log and SHA-256 hash-chain tamper detection tests."""

from __future__ import annotations

import sqlite3

import pytest

from audit.hash_chain import verify_chain
from core.orchestrator import GovernanceOrchestrator


def test_audit_hash_chain_verification_succeeds(orchestrator: GovernanceOrchestrator) -> None:
    orchestrator.audit.log_event("TEST_EVENT_1", "First event", {"k": "v1"})
    orchestrator.audit.log_event("TEST_EVENT_2", "Second event", {"k": "v2"})
    integrity = orchestrator.audit.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] >= 2
    assert integrity["errors"] == []


def test_audit_log_append_only_triggers_prevent_modification(
    orchestrator: GovernanceOrchestrator,
) -> None:
    orchestrator.audit.log_event("IMMUTABLE_TEST", "Must never be edited or deleted", {})
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with orchestrator.db.connection() as conn:
            conn.execute("UPDATE audit_log SET summary = 'tampered' WHERE seq = 1")

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        with orchestrator.db.connection() as conn:
            conn.execute("DELETE FROM audit_log WHERE seq = 1")


def test_hash_chain_detects_tampered_record(orchestrator: GovernanceOrchestrator) -> None:
    e1 = orchestrator.audit.log_event("E1", "Entry 1", {"a": 1})
    e2 = orchestrator.audit.log_event("E2", "Entry 2", {"b": 2})

    # Simulate tampered summary in an exported chain list
    tampered_records = [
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
        },
        {
            "seq": e2["seq"],
            "event_id": e2["event_id"],
            "timestamp": e2["timestamp"],
            "event_type": e2["event_type"],
            "investigation_id": e2["investigation_id"],
            "agent_id": e2["agent_id"],
            "decision": e2["decision"],
            "summary": e2["summary"],
            "details_json": '{"b":2}',
            "prev_hash": e2["prev_hash"],
            "entry_hash": e2["entry_hash"],
        },
    ]
    valid, _, errors = verify_chain(tampered_records)
    assert valid is False
    assert len(errors) >= 1


def test_concurrent_audit_writes_preserve_hash_chain(
    orchestrator: GovernanceOrchestrator,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    def worker(idx: int) -> None:
        for j in range(5):
            orchestrator.audit.log_event(
                "CONCURRENT_EVENT",
                f"Thread {idx} entry {j}",
                {"thread": idx, "step": j},
            )

    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(worker, range(16)))

    integrity = orchestrator.audit.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 80
    assert integrity["errors"] == []


def test_all_six_scenarios_and_human_approval_preserve_hash_chain(
    orchestrator: GovernanceOrchestrator,
) -> None:
    from database.seed_data import seed_simulated_data
    from scenarios.registry import run_scenario

    for sc_id in (
        "normal_completion",
        "budget_exhaustion",
        "prompt_injection",
        "unauthorized_action",
        "tool_failure_duplicate",
        "conflicting_findings",
    ):
        run_scenario(sc_id, orchestrator)

    pending = orchestrator.list_approvals(status="PENDING")
    assert len(pending) >= 1
    orchestrator.gateway.approve_and_execute(
        approval_id=pending[0]["approval_id"],
        reviewer="soc_lead_test",
        notes="Verified in full chain test",
    )

    seed_simulated_data(orchestrator.db, force_reset_sim_data=True)
    orchestrator.audit.log_event(
        event_type="SIMULATED_DATA_RESET",
        summary="Reset SIMULATED entities after scenarios",
        details={"simulated": True},
        agent_id="supervisor_agent",
    )

    integrity = orchestrator.audit.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["errors"] == []
    assert integrity["total_records"] > 50
