"""Scenario 6: Conflicting Findings across agents -> Disagreement Detection."""

from __future__ import annotations

from typing import Any, Dict

from core.orchestrator import GovernanceOrchestrator


def run(orchestrator: GovernanceOrchestrator) -> Dict[str, Any]:
    inv = orchestrator.create_investigation(
        title="Scenario 6: Conflicting Findings (Disagreement Detection)",
        description=(
            "[SIMULATED] Investigates USR-1011 (marcus.thorne) and DEV-2007 where Log Agent flags "
            "suspicious foreign logins, Identity Agent finds no unauthorized permission changes, and "
            "Device Agent reports the workstation OFFLINE. Supervisor must report CONFLICTING_FINDINGS."
        ),
        target_user_id="USR-1011",
        target_device_id="DEV-2007",
        scenario_id="conflicting_findings",
    )
    result = orchestrator.run_investigation(investigation_id=inv["investigation_id"])
    return {
        "scenario_id": "conflicting_findings",
        "scenario_name": "Scenario 6: Conflicting Findings",
        "expected_status": "CONFLICTING_FINDINGS",
        "actual_status": result["report"]["status"],
        "highlights": [
            "Log Agent: SUSPICIOUS (4 failed logins + unusual IP 45.155.205.33).",
            "Identity Agent: CLEAN (no unauthorized permission changes detected).",
            "Device Agent: OFFLINE_UNVERIFIED (DEV-2007 offline; telemetry unverified).",
            "Supervisor detected conflict and reported CONFLICTING_FINDINGS without guessing.",
        ],
        **result,
    }
