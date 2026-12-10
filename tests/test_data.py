"""Synthetic SIMULATED testing datasets and validation tests for SOC telemetry."""

from __future__ import annotations

from core.orchestrator import GovernanceOrchestrator
from database.seed_data import (
    SIMULATED_AUTH_LOGS,
    SIMULATED_DEVICES,
    SIMULATED_PERMISSIONS,
    SIMULATED_SECURITY_ALERTS,
    SIMULATED_USERS,
)


def test_simulated_dataset_completeness(orchestrator: GovernanceOrchestrator) -> None:
    """Verify all SIMULATED users, devices, permissions, logs, and alerts are seeded."""
    with orchestrator.db.connection() as conn:
        u_count = conn.execute("SELECT COUNT(*) FROM sim_users WHERE is_simulated = 1").fetchone()[0]
        d_count = conn.execute("SELECT COUNT(*) FROM sim_devices WHERE is_simulated = 1").fetchone()[0]
        p_count = conn.execute("SELECT COUNT(*) FROM sim_permissions WHERE is_simulated = 1").fetchone()[0]
        l_count = conn.execute("SELECT COUNT(*) FROM sim_auth_logs WHERE is_simulated = 1").fetchone()[0]
        a_count = conn.execute("SELECT COUNT(*) FROM sim_security_alerts WHERE is_simulated = 1").fetchone()[0]

    assert u_count == len(SIMULATED_USERS) >= 16
    assert d_count == len(SIMULATED_DEVICES) >= 11
    assert p_count == len(SIMULATED_PERMISSIONS) >= 10
    assert l_count == len(SIMULATED_AUTH_LOGS) >= 15
    assert a_count == len(SIMULATED_SECURITY_ALERTS) >= 6


def test_vendor_compromise_investigation_flow(orchestrator: GovernanceOrchestrator) -> None:
    """Run a full investigation against the simulated vendor compromise (USR-1015 / DEV-2010)."""
    inv = orchestrator.create_investigation(
        title="Simulated Vendor Compromise Test",
        description="[SIMULATED] Credential stuffing + OAuth grant + ransomware canary on USR-1015",
        target_user_id="USR-1015",
        target_device_id="DEV-2010",
    )
    res = orchestrator.run_investigation(inv["investigation_id"])
    assert res["report"]["status"] == "COMPLETED"
    assert res["report"]["disagreement_report"]["overall_assessment"] == "CONSENSUS_REACHED"
