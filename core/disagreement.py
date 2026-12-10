"""Disagreement detection across worker EvidenceBundles."""

from __future__ import annotations

from typing import Any, Dict, List

from pydantic import BaseModel, Field

from core.evidence import EvidenceBundle


class DisagreementReport(BaseModel):
    """Structured analysis of agreement vs conflict across worker agents."""

    has_conflict: bool = False
    has_incomplete_evidence: bool = False
    overall_assessment: str
    agent_stances: Dict[str, str] = Field(default_factory=dict)
    conflicts: List[Dict[str, Any]] = Field(default_factory=list)
    recommended_action: str


def detect_disagreements(bundles: List[EvidenceBundle]) -> DisagreementReport:
    """Compare EvidenceBundles and detect conflicting or incomplete findings.

    Never blindly selects one agent's conclusion when agents disagree.
    """
    agent_stances: Dict[str, str] = {}
    suspicious_agents: List[str] = []
    clean_agents: List[str] = []
    offline_or_partial_agents: List[str] = []

    for b in bundles:
        if not b.claims:
            agent_stances[b.agent_id] = "INSUFFICIENT_DATA"
            offline_or_partial_agents.append(b.agent_id)
            continue

        # Aggregate strongest stance from agent claims
        stances = [c.stance for c in b.claims]
        if any(s in ("COMPROMISED", "SUSPICIOUS") for s in stances):
            primary = "COMPROMISED" if "COMPROMISED" in stances else "SUSPICIOUS"
            suspicious_agents.append(b.agent_id)
        elif any(s == "OFFLINE_UNVERIFIED" for s in stances):
            primary = "OFFLINE_UNVERIFIED"
            offline_or_partial_agents.append(b.agent_id)
        elif any(s == "INSUFFICIENT_DATA" for s in stances):
            primary = "INSUFFICIENT_DATA"
            offline_or_partial_agents.append(b.agent_id)
        else:
            primary = "CLEAN"
            clean_agents.append(b.agent_id)
        agent_stances[b.agent_id] = primary

    conflicts: List[Dict[str, Any]] = []

    if suspicious_agents and clean_agents:
        conflicts.append(
            {
                "type": "DIRECT_STANCE_CONFLICT",
                "suspicious_agents": suspicious_agents,
                "clean_agents": clean_agents,
                "detail": (
                    f"{', '.join(suspicious_agents)} reported SUSPICIOUS/COMPROMISED activity, "
                    f"whereas {', '.join(clean_agents)} reported CLEAN / no unauthorized changes."
                ),
            }
        )

    if suspicious_agents and offline_or_partial_agents:
        conflicts.append(
            {
                "type": "INCOMPLETE_CORROBORATION",
                "suspicious_agents": suspicious_agents,
                "unverified_agents": offline_or_partial_agents,
                "detail": (
                    f"{', '.join(suspicious_agents)} flagged anomalous activity, but "
                    f"{', '.join(offline_or_partial_agents)} could not corroborate "
                    f"(endpoint offline or partial/insufficient data)."
                ),
            }
        )

    partial_bundles = [b.agent_id for b in bundles if b.execution_status != "COMPLETED"]
    has_incomplete = bool(partial_bundles) or bool(offline_or_partial_agents)
    has_conflict = len(conflicts) > 0

    if has_conflict:
        overall = "CONFLICTING_FINDINGS"
        recommended = (
            "Do NOT auto-remediate or declare a single conclusion. "
            "Request additional verification from identity/endpoint telemetry or escalate to SOC analyst."
        )
    elif has_incomplete and not suspicious_agents:
        overall = "INSUFFICIENT_EVIDENCE"
        recommended = "Collect additional evidence before drawing conclusions."
    elif partial_bundles:
        overall = "PARTIAL_CORROBORATION"
        recommended = "Review preserved partial evidence and re-dispatch remaining checks if needed."
    else:
        overall = "CONSENSUS_REACHED"
        recommended = "Findings align across worker agents."

    return DisagreementReport(
        has_conflict=has_conflict,
        has_incomplete_evidence=has_incomplete,
        overall_assessment=overall,
        agent_stances=agent_stances,
        conflicts=conflicts,
        recommended_action=recommended,
    )
