"""Validated EvidenceBundle schema and persistence helpers."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, model_validator

from database.db import DatabaseManager


class EvidenceItem(BaseModel):
    """A single grounded piece of evidence returned from a tool call."""

    evidence_id: str
    source_type: str  # e.g., auth_log, permission_record, device_status, security_alert
    source_ref: str   # e.g., LOG-5004, PRM-002, DEV-2001, ALT-9001
    timestamp: str
    summary: str
    severity: str = "INFO"
    untrusted_source: bool = True
    raw_excerpt: Optional[str] = None


class Claim(BaseModel):
    """An analytical claim backed by explicit supporting evidence IDs."""

    claim_id: str
    statement: str
    stance: str  # COMPROMISED, SUSPICIOUS, CLEAN, OFFLINE_UNVERIFIED, INSUFFICIENT_DATA
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class ToolExecutionRecord(BaseModel):
    """Record of one tool request/outcome made through the Tool Gateway."""

    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    status: str  # SUCCESS, BLOCKED, FAILED, PENDING_APPROVAL, RETRIED_SUCCESS
    timestamp: str
    details: str = ""


class EvidenceBundle(BaseModel):
    """Structured EvidenceBundle returned by every worker agent."""

    bundle_id: str = Field(default_factory=lambda: f"EVB-{uuid.uuid4().hex[:10].upper()}")
    agent_id: str
    investigation_id: str
    work_order_id: str
    claims: List[Claim] = Field(default_factory=list)
    supporting_evidence: List[EvidenceItem] = Field(default_factory=list)
    conflicting_evidence: List[EvidenceItem] = Field(default_factory=list)
    assumptions: List[str] = Field(default_factory=list)
    confidence_score: float = Field(ge=0.0, le=1.0, default=0.0)
    tool_history: List[ToolExecutionRecord] = Field(default_factory=list)
    execution_status: str = "COMPLETED"  # COMPLETED, PARTIAL, FAILED, INSUFFICIENT_EVIDENCE
    stop_reason: str = "COMPLETED_SUCCESSFULLY"
    prompt_injections_detected: List[Dict[str, str]] = Field(default_factory=list)
    budget_snapshot: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_claim_references(self) -> "EvidenceBundle":
        """Ensure every claim references at least one valid supporting evidence item."""
        known_ids = {ev.evidence_id for ev in self.supporting_evidence}
        known_ids.update(ev.source_ref for ev in self.supporting_evidence)
        for claim in self.claims:
            if not claim.supporting_evidence_ids:
                raise ValueError(
                    f"Claim '{claim.claim_id}' has no supporting_evidence_ids; unsupported claims are forbidden."
                )
            missing = [eid for eid in claim.supporting_evidence_ids if eid not in known_ids]
            if missing:
                raise ValueError(
                    f"Claim '{claim.claim_id}' references unknown evidence IDs: {missing}"
                )
        return self


def save_evidence_bundle(db: DatabaseManager, bundle: EvidenceBundle) -> None:
    """Persist an EvidenceBundle to SQLite."""
    now = datetime.now(timezone.utc).isoformat()
    with db.connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO evidence_bundles
            (bundle_id, investigation_id, agent_id, work_order_id, execution_status,
             stop_reason, confidence_score, bundle_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                bundle.bundle_id,
                bundle.investigation_id,
                bundle.agent_id,
                bundle.work_order_id,
                bundle.execution_status,
                bundle.stop_reason,
                bundle.confidence_score,
                bundle.model_dump_json(),
                now,
            ),
        )


def load_evidence_bundles(db: DatabaseManager, investigation_id: str) -> List[EvidenceBundle]:
    """Load all EvidenceBundles for an investigation."""
    with db.connection() as conn:
        rows = conn.execute(
            "SELECT bundle_json FROM evidence_bundles WHERE investigation_id = ? ORDER BY created_at ASC",
            (investigation_id,),
        ).fetchall()
    return [EvidenceBundle.model_validate_json(r["bundle_json"]) for r in rows]
