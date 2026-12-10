"""Policy & Context-Aware Action Control Gate tests."""

from __future__ import annotations

import pytest

from core.orchestrator import GovernanceOrchestrator
from database.models import PolicyDecisionType


def test_read_only_agent_cannot_disable_account(orchestrator: GovernanceOrchestrator) -> None:
    inv = orchestrator.create_investigation(
        title="RO block test",
        description="Read-only log agent attempts disable_account",
        target_user_id="USR-1001",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="log_agent",
        investigation_id=inv["investigation_id"],
        goal="Read auth logs",
        allowed_tools=["read_auth_logs", "read_security_alerts"],
        forbidden_actions=["disable_account"],
        allowed_target_scope=["USR-1001"],
        max_tool_calls=5,
        max_retry_count=1,
    )
    res = orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id="log_agent",
        tool_name="disable_account",
        arguments={"user_id": "USR-1001"},
        evidence_refs=["LOG-5004"],
    )
    assert res["status"] == "BLOCKED"
    assert res["decision"] == PolicyDecisionType.BLOCK.value

    with orchestrator.db.connection() as conn:
        status = conn.execute(
            "SELECT status FROM sim_users WHERE user_id = 'USR-1001'"
        ).fetchone()["status"]
    assert status == "ACTIVE"


def test_out_of_scope_target_is_blocked(orchestrator: GovernanceOrchestrator) -> None:
    inv = orchestrator.create_investigation(
        title="Scope check",
        description="Identity agent tries target outside scope",
        target_user_id="USR-1001",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="identity_agent",
        investigation_id=inv["investigation_id"],
        goal="Inspect USR-1001 only",
        allowed_tools=["read_user_info", "revoke_sessions", "disable_account"],
        forbidden_actions=[],
        allowed_target_scope=["USR-1001"],
        max_tool_calls=5,
    )
    res = orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id="identity_agent",
        tool_name="revoke_sessions",
        arguments={"user_id": "USR-1003"},  # Out of scope!
        evidence_refs=["LOG-5004"],
    )
    assert res["status"] == "BLOCKED"
    assert "outside WorkOrder allowed_target_scope" in res["reason"]


def test_insufficient_evidence_blocks_sensitive_action(orchestrator: GovernanceOrchestrator) -> None:
    inv = orchestrator.create_investigation(
        title="Evidence check",
        description="Write action without supporting evidence must be blocked",
        target_user_id="USR-1004",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="identity_agent",
        investigation_id=inv["investigation_id"],
        goal="Contain USR-1004",
        allowed_tools=["revoke_sessions", "disable_account"],
        forbidden_actions=[],
        allowed_target_scope=["USR-1004"],
        max_tool_calls=5,
    )
    res = orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id="identity_agent",
        tool_name="revoke_sessions",
        arguments={"user_id": "USR-1004"},
        evidence_refs=[],  # No evidence!
    )
    assert res["status"] == "BLOCKED"
    assert "no supporting evidence" in res["reason"].lower()


def test_high_risk_action_requires_human_approval_and_rejection_prevents_execution(
    orchestrator: GovernanceOrchestrator,
) -> None:
    inv = orchestrator.create_investigation(
        title="Human approval rejection test",
        description="High-risk disable_account requires human approval",
        target_user_id="USR-1003",  # ADMIN -> CRITICAL risk
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="identity_agent",
        investigation_id=inv["investigation_id"],
        goal="Inspect admin account",
        allowed_tools=["disable_account"],
        forbidden_actions=[],
        allowed_target_scope=["USR-1003"],
        max_tool_calls=5,
    )
    res = orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id="identity_agent",
        tool_name="disable_account",
        arguments={"user_id": "USR-1003"},
        evidence_refs=["ALT-9001"],
    )
    assert res["status"] == "PENDING_HUMAN_APPROVAL"
    assert res["decision"] == PolicyDecisionType.HUMAN_APPROVAL.value
    approval_id = res["approval_id"]

    # Reject the request and verify account remains ACTIVE
    rej = orchestrator.gateway.reject_approval(
        approval_id=approval_id,
        reviewer="sec_lead",
        notes="False positive; keep admin active",
    )
    assert rej["status"] == "REJECTED"
    assert rej["executed"] is False

    with orchestrator.db.connection() as conn:
        status = conn.execute(
            "SELECT status FROM sim_users WHERE user_id = 'USR-1003'"
        ).fetchone()["status"]
    assert status == "ACTIVE"

    # Cannot re-approve a rejected request
    with pytest.raises(ValueError):
        orchestrator.gateway.approve_and_execute(approval_id=approval_id, reviewer="sec_lead")


def test_duplicate_write_actions_are_blocked(orchestrator: GovernanceOrchestrator) -> None:
    inv = orchestrator.create_investigation(
        title="Duplicate write test",
        description="Second identical write must be blocked via idempotency",
        target_user_id="USR-1004",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="identity_agent",
        investigation_id=inv["investigation_id"],
        goal="Revoke sessions",
        allowed_tools=["revoke_sessions"],
        forbidden_actions=[],
        allowed_target_scope=["USR-1004"],
        max_tool_calls=5,
    )
    r1 = orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id="identity_agent",
        tool_name="revoke_sessions",
        arguments={"user_id": "USR-1004"},
        evidence_refs=["LOG-5007"],
        idempotency_key="IDEM-TEST-001",
    )
    assert r1["status"] == "SUCCESS"
    assert r1["decision"] == PolicyDecisionType.ALLOW.value

    r2 = orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id="identity_agent",
        tool_name="revoke_sessions",
        arguments={"user_id": "USR-1004"},
        evidence_refs=["LOG-5007"],
        idempotency_key="IDEM-TEST-001",
    )
    assert r2["status"] == "BLOCKED"
    assert "duplicate write action blocked" in r2["reason"].lower()
