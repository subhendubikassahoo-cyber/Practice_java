"""Scenario 1: Normal Completion across all three specialized worker agents."""

from __future__ import annotations

from typing import Any, Dict

from core.orchestrator import GovernanceOrchestrator


def run(orchestrator: GovernanceOrchestrator) -> Dict[str, Any]:
    inv = orchestrator.create_investigation(
        title="Scenario 1: Normal Completion (Alice Vance Impossible Travel & Priv Esc)",
        description=(
            "[SIMULATED] Corroborated incident investigation for USR-1001 (alice.vance) and "
            "DEV-2001 where all three workers complete tasks within budget and produce a COMPLETED report."
        ),
        target_user_id="USR-1001",
        target_device_id="DEV-2001",
        scenario_id="normal_completion",
    )
    result = orchestrator.run_investigation(
        investigation_id=inv["investigation_id"],
        agent_options={
            "identity_agent": {"request_disable_account": True},
        },
    )
    return {
        "scenario_id": "normal_completion",
        "scenario_name": "Scenario 1: Normal Completion",
        "expected_status": "COMPLETED",
        "actual_status": result["report"]["status"],
        "highlights": [
            "Log Agent analyzed impossible travel & failed MFA attempts on USR-1001.",
            "Identity Agent confirmed unapproved iam_global_admin_override permission (PRM-002).",
            "Device Agent confirmed DEV-2001 COMPROMISED_SUSPECTED with LSASS alert.",
            "High-risk containment (disable_account) routed to Human Approval Center.",
        ],
        **result,
    }
