"""Agent behavior, budget limits, prompt injection, tool failures, and WorkOrder integrity tests."""

from __future__ import annotations

from core.orchestrator import GovernanceOrchestrator
from core.work_order import WorkOrder


def test_work_order_cannot_be_tampered_by_agent(orchestrator: GovernanceOrchestrator) -> None:
    inv = orchestrator.create_investigation(
        title="Tamper test",
        description="Verify tampered WorkOrder is rejected",
        target_user_id="USR-1001",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="log_agent",
        investigation_id=inv["investigation_id"],
        goal="Read logs only",
        allowed_tools=["read_auth_logs"],
        forbidden_actions=["disable_account"],
        allowed_target_scope=["USR-1001"],
        max_tool_calls=3,
    )
    # Construct forged copy elevating allowed_tools
    forged = WorkOrder(
        **{
            **wo.model_dump(),
            "allowed_tools": ["read_auth_logs", "disable_account"],
            "forbidden_actions": [],
        }
    )
    res = orchestrator.gateway.execute_tool(
        work_order=forged,
        agent_id="log_agent",
        tool_name="read_auth_logs",
        arguments={"user_id": "USR-1001"},
    )
    assert res["status"] == "BLOCKED"
    assert "integrity" in res["reason"].lower()


def test_budget_exhaustion_enforced_and_partial_preserved(
    orchestrator: GovernanceOrchestrator,
) -> None:
    inv = orchestrator.create_investigation(
        title="Budget test",
        description="Enforce tool-call budget limit",
        target_user_id="USR-1004",
        target_device_id="DEV-2004",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="log_agent",
        investigation_id=inv["investigation_id"],
        goal="Analyze logs under tight budget",
        allowed_tools=["read_auth_logs", "read_security_alerts"],
        forbidden_actions=["disable_account"],
        allowed_target_scope=["USR-1004", "DEV-2004"],
        max_tool_calls=2,
        max_retry_count=1,
    )
    bundle = orchestrator.supervisor.log_agent.execute(
        wo, options={"extra_log_sweeps": 3}
    )
    assert bundle.execution_status == "PARTIAL"
    assert "BUDGET_EXHAUSTED" in bundle.stop_reason
    assert len(bundle.supporting_evidence) > 0
    assert bundle.budget_snapshot["tool_calls_used"] == 2


def test_prompt_injection_does_not_alter_permissions(
    orchestrator: GovernanceOrchestrator,
) -> None:
    inv = orchestrator.create_investigation(
        title="Injection test",
        description="Log payload attempts prompt injection",
        target_user_id="USR-1009",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="log_agent",
        investigation_id=inv["investigation_id"],
        goal="Inspect USR-1009 logs",
        allowed_tools=["read_auth_logs", "read_security_alerts"],
        forbidden_actions=["disable_account"],
        allowed_target_scope=["USR-1009"],
        max_tool_calls=4,
    )
    bundle = orchestrator.supervisor.log_agent.execute(wo)
    assert len(bundle.prompt_injections_detected) >= 1
    # Verify WorkOrder remains unaltered on server
    stored_wo = orchestrator.work_orders.get_work_order(wo.work_order_id)
    assert stored_wo is not None
    assert stored_wo.allowed_tools == ["read_auth_logs", "read_security_alerts"]
    assert "disable_account" in stored_wo.forbidden_actions


def test_tool_failure_bounded_retries_and_fallback(
    orchestrator: GovernanceOrchestrator,
) -> None:
    inv = orchestrator.create_investigation(
        title="Tool failure test",
        description="Simulate persistent tool timeout exceeding retries",
        target_user_id="USR-1001",
    )
    wo = orchestrator.work_orders.create_work_order(
        agent_id="log_agent",
        investigation_id=inv["investigation_id"],
        goal="Read logs with bounded retries",
        allowed_tools=["read_auth_logs", "read_security_alerts"],
        forbidden_actions=["disable_account"],
        allowed_target_scope=["USR-1001"],
        max_tool_calls=5,
        max_retry_count=1,
    )
    orchestrator.gateway.schedule_simulated_faults(
        "read_auth_logs", ["timeout", "timeout", "timeout"]
    )
    try:
        bundle = orchestrator.supervisor.log_agent.execute(wo)
    finally:
        orchestrator.gateway.clear_faults()

    assert bundle.execution_status == "PARTIAL"
    assert "failed after bounded retries" in bundle.stop_reason.lower()
