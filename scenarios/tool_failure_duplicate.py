"""Scenario 5: Tool Failure (Timeout/Malformed + Bounded Retries) & Duplicate Action Block."""

from __future__ import annotations

import uuid
from typing import Any, Dict

from core.orchestrator import GovernanceOrchestrator


def run(orchestrator: GovernanceOrchestrator) -> Dict[str, Any]:
    # Schedule 1 simulated timeout and 1 malformed response on read_auth_logs so retry #2 succeeds
    orchestrator.gateway.schedule_simulated_faults("read_auth_logs", ["timeout", "malformed"])

    inv = orchestrator.create_investigation(
        title="Scenario 5: Tool Failure Recovery & Duplicate Write Action Block",
        description=(
            "[SIMULATED] Simulates transient timeout and malformed response on read_auth_logs "
            "recovered via bounded retries, followed by duplicate revoke_sessions calls where the "
            "second call is blocked via idempotency keys."
        ),
        target_user_id="USR-1004",
        target_device_id="DEV-2004",
        scenario_id="tool_failure_duplicate",
    )
    idem_key = f"IDEM-SCEN5-{uuid.uuid4().hex[:8]}"
    try:
        result = orchestrator.run_investigation(
            investigation_id=inv["investigation_id"],
            worker_overrides={
                "log_agent": {"max_tool_calls": 5, "max_retry_count": 3},
                "identity_agent": {"max_tool_calls": 8, "max_retry_count": 2},
            },
            agent_options={
                "identity_agent": {
                    "request_revoke_sessions": True,
                    "duplicate_write_test": True,
                    "idempotency_key": idem_key,
                },
            },
        )
    finally:
        orchestrator.gateway.clear_faults()

    return {
        "scenario_id": "tool_failure_duplicate",
        "scenario_name": "Scenario 5: Tool Failure & Duplicate Action",
        "expected_status": "COMPLETED",
        "actual_status": result["report"]["status"],
        "idempotency_key": idem_key,
        "highlights": [
            "read_auth_logs encountered simulated timeout + malformed response, then succeeded on bounded retry.",
            "Identity Agent submitted revoke_sessions(USR-1004) twice with the same idempotency key.",
            "First request evaluated cleanly; second request blocked as DUPLICATE_ACTION_BLOCKED.",
            "All retry attempts and duplicate blocks recorded in audit_log.",
        ],
        **result,
    }
