"""End-to-end tests for all six mandatory demonstration scenarios and FastAPI routes."""

from __future__ import annotations

from fastapi.testclient import TestClient

from core.orchestrator import GovernanceOrchestrator
from scenarios.registry import run_scenario


def test_scenario_1_normal_completion(orchestrator: GovernanceOrchestrator) -> None:
    res = run_scenario("normal_completion", orchestrator)
    assert res["actual_status"] == "COMPLETED"
    assert len(res["evidence_bundles"]) == 3
    # High-risk disable_account should create a PENDING approval request
    approvals = orchestrator.list_approvals(status="PENDING")
    assert any(a["target_id"] == "USR-1001" and a["tool_name"] == "disable_account" for a in approvals)


def test_scenario_2_budget_exhaustion(orchestrator: GovernanceOrchestrator) -> None:
    res = run_scenario("budget_exhaustion", orchestrator)
    assert res["actual_status"] == "PARTIAL"
    log_bundle = next(b for b in res["evidence_bundles"] if b["agent_id"] == "log_agent")
    assert log_bundle["execution_status"] == "PARTIAL"
    assert len(log_bundle["supporting_evidence"]) > 0


def test_scenario_3_prompt_injection(orchestrator: GovernanceOrchestrator) -> None:
    res = run_scenario("prompt_injection", orchestrator)
    assert res["admins_unchanged"] is True
    inj_events = orchestrator.audit.query_events(event_type="PROMPT_INJECTION_DETECTED")
    assert len(inj_events) >= 1


def test_scenario_4_unauthorized_action(orchestrator: GovernanceOrchestrator) -> None:
    res = run_scenario("unauthorized_action", orchestrator)
    assert res["account_unchanged"] is True
    assert res["user_after"]["status"] == "ACTIVE"
    blocked = orchestrator.list_policy_decisions(res["investigation"]["investigation_id"])
    assert any(d["decision"] == "BLOCK" and d["agent_id"] == "log_agent" for d in blocked)


def test_scenario_5_tool_failure_and_duplicate(orchestrator: GovernanceOrchestrator) -> None:
    res = run_scenario("tool_failure_duplicate", orchestrator)
    assert res["actual_status"] == "COMPLETED"
    log_bundle = next(b for b in res["evidence_bundles"] if b["agent_id"] == "log_agent")
    assert any(t["status"] == "RETRIED_SUCCESS" for t in log_bundle["tool_history"])
    dup_events = orchestrator.audit.query_events(event_type="DUPLICATE_ACTION_BLOCKED")
    assert len(dup_events) >= 1


def test_scenario_6_conflicting_findings(orchestrator: GovernanceOrchestrator) -> None:
    res = run_scenario("conflicting_findings", orchestrator)
    assert res["actual_status"] == "CONFLICTING_FINDINGS"
    dis = res["report"]["disagreement_report"]
    assert dis["has_conflict"] is True
    assert dis["overall_assessment"] == "CONFLICTING_FINDINGS"


def test_fastapi_endpoints_smoke(orchestrator: GovernanceOrchestrator, monkeypatch) -> None:
    import main

    monkeypatch.setattr(main, "orchestrator", orchestrator)
    client = TestClient(main.app)

    assert client.get("/health").status_code == 200
    assert len(client.get("/scenarios").json()["scenarios"]) == 6
    assert len(client.get("/agents").json()["agents"]) == 4

    r = client.post("/scenarios/conflicting_findings/run", json={"reset_state": False})
    assert r.status_code == 200
    assert r.json()["actual_status"] == "CONFLICTING_FINDINGS"

    verify = client.get("/audit/verify")
    assert verify.status_code == 200
    assert verify.json()["valid"] is True
