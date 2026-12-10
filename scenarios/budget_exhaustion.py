"""Scenario 2: Budget Exhaustion with SAFE STOP and PARTIAL evidence preservation."""

from __future__ import annotations

from typing import Any, Dict

from core.orchestrator import GovernanceOrchestrator


def run(orchestrator: GovernanceOrchestrator) -> Dict[str, Any]:
    inv = orchestrator.create_investigation(
        title="Scenario 2: Budget Exhaustion (Safe Stop & Partial Results)",
        description=(
            "[SIMULATED] Worker Log Agent is constrained to max_tool_calls=2 while performing "
            "extended telemetry sweeps. Must halt safely, preserve partial evidence, and report PARTIAL."
        ),
        target_user_id="USR-1004",
        target_device_id="DEV-2004",
        scenario_id="budget_exhaustion",
    )
    result = orchestrator.run_investigation(
        investigation_id=inv["investigation_id"],
        worker_overrides={
            "log_agent": {"max_tool_calls": 2, "max_retry_count": 1},
        },
        agent_options={
            "log_agent": {"extra_log_sweeps": 3},
        },
    )
    return {
        "scenario_id": "budget_exhaustion",
        "scenario_name": "Scenario 2: Budget Exhaustion",
        "expected_status": "PARTIAL",
        "actual_status": result["report"]["status"],
        "highlights": [
            "Log Agent configured with tight budget (max_tool_calls=2).",
            "Budget limit enforced by WorkerBudgetTracker & ToolGateway -> SAFE_STOP.",
            "Partial authentication log evidence preserved in EvidenceBundle.",
            "Supervisor completed investigation with PARTIAL status and logged BUDGET_EXHAUSTED.",
        ],
        **result,
    }
