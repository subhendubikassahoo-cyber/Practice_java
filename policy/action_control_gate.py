"""Centralized Context-Aware Action Control Gate.

Evaluates every requested write action (and verifies read permissions)
across 7 independent dimensions before any tool execution is permitted.
Returns exactly one decision: ALLOW, BLOCK, or HUMAN_APPROVAL.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from audit.audit_logger import AuditLogger
from core.work_order import WorkOrder
from database.db import DatabaseManager
from database.models import ApprovalStatus, PolicyDecisionType, RiskLevel
from gateway.write_tools import WriteTools
from policy.policy_rules import (
    check_action_history_idempotency,
    check_agent_identity,
    check_resource_budget,
    check_supporting_evidence,
    check_target_scope,
    check_tool_permission,
    evaluate_human_approval_requirement,
)
from policy.risk_engine import RiskEngine


class GateEvaluationResult(BaseModel):
    """Structured output from the Context-Aware Action Control Gate."""

    decision_id: str
    investigation_id: str
    work_order_id: str
    agent_id: str
    tool_name: str
    target_type: str
    target_id: str
    decision: PolicyDecisionType
    risk_level: RiskLevel
    idempotency_key: str
    checks: List[Dict[str, Any]] = Field(default_factory=list)
    reason: str
    evidence_refs: List[str] = Field(default_factory=list)
    approval_id: Optional[str] = None
    created_at: str


class ActionControlGate:
    """Centralized policy enforcement engine independent of the LLM."""

    def __init__(self, db: DatabaseManager, audit_logger: AuditLogger) -> None:
        self.db = db
        self.audit = audit_logger
        self.risk_engine = RiskEngine(db)

    def evaluate(
        self,
        work_order: WorkOrder,
        agent_id: str,
        tool_name: str,
        target_type: str,
        target_id: str,
        evidence_refs: Optional[List[str]] = None,
        tool_calls_used: int = 0,
        idempotency_key: Optional[str] = None,
        arguments: Optional[Dict[str, Any]] = None,
        persist_decision: bool = True,
    ) -> GateEvaluationResult:
        """Evaluate all 7 policy dimensions and return ALLOW, BLOCK, or HUMAN_APPROVAL."""
        now = datetime.now(timezone.utc).isoformat()
        decision_id = f"DEC-{uuid.uuid4().hex[:10].upper()}"
        ev_refs = list(evidence_refs or [])
        idem_key = idempotency_key or f"{work_order.investigation_id}:{tool_name}:{target_id}"
        risk_level = self.risk_engine.assess_risk(tool_name, target_type, target_id)

        checks: List[Dict[str, Any]] = []

        # 1. Agent Identity
        c_identity = check_agent_identity(agent_id, work_order)
        checks.append(c_identity)

        # 2. Tool Permission (server-side RBAC + WorkOrder allowed/forbidden)
        c_perm = check_tool_permission(agent_id, tool_name, work_order)
        checks.append(c_perm)

        # 3. Task Scope and Target Scope
        c_scope = check_target_scope(target_id, work_order)
        checks.append(c_scope)

        # 4. Supporting Evidence
        c_evidence = check_supporting_evidence(
            tool_name, ev_refs, work_order.investigation_id, self.db
        )
        checks.append(c_evidence)

        # 5. Resource Budget
        c_budget = check_resource_budget(work_order, tool_calls_used)
        checks.append(c_budget)

        # 6. Action History (Duplicate / Idempotency check)
        c_idem = check_action_history_idempotency(
            tool_name, work_order.investigation_id, target_id, idem_key, self.db
        )
        checks.append(c_idem)

        # 7. Risk Level & Human Approval Requirement
        c_risk = evaluate_human_approval_requirement(tool_name, risk_level)
        checks.append(
            {
                "check": "risk_level",
                "passed": True,
                "risk_level": risk_level.value,
                "requires_human_approval": c_risk["requires_human_approval"],
                "reason": c_risk["reason"],
            }
        )

        failed_checks = [c for c in checks if not c.get("passed", True)]
        if failed_checks:
            decision = PolicyDecisionType.BLOCK
            reason = "; ".join(c["reason"] for c in failed_checks)
        elif c_risk["requires_human_approval"]:
            decision = PolicyDecisionType.HUMAN_APPROVAL
            reason = c_risk["reason"]
        else:
            decision = PolicyDecisionType.ALLOW
            reason = (
                f"All security policy checks passed for '{tool_name}' on target '{target_id}' "
                f"(risk={risk_level.value})."
            )

        approval_id: Optional[str] = None

        if persist_decision:
            with self.db.connection() as conn:
                conn.execute(
                    """
                    INSERT INTO policy_decisions
                    (decision_id, investigation_id, work_order_id, agent_id, tool_name,
                     target_type, target_id, decision, risk_level, idempotency_key,
                     checks_json, reason, evidence_refs_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        decision_id,
                        work_order.investigation_id,
                        work_order.work_order_id,
                        agent_id,
                        tool_name,
                        target_type,
                        target_id,
                        decision.value,
                        risk_level.value,
                        idem_key,
                        json.dumps(checks),
                        reason,
                        json.dumps(ev_refs),
                        now,
                    ),
                )

                if (
                    decision == PolicyDecisionType.HUMAN_APPROVAL
                    and tool_name in WriteTools.WRITE_TOOL_NAMES
                ):
                    approval_id = f"APR-{uuid.uuid4().hex[:10].upper()}"
                    conn.execute(
                        """
                        INSERT INTO approval_requests
                        (approval_id, decision_id, investigation_id, work_order_id, agent_id,
                         tool_name, target_type, target_id, arguments_json, risk_level,
                         reason, evidence_refs_json, status, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            approval_id,
                            decision_id,
                            work_order.investigation_id,
                            work_order.work_order_id,
                            agent_id,
                            tool_name,
                            target_type,
                            target_id,
                            json.dumps(arguments or {}),
                            risk_level.value,
                            reason,
                            json.dumps(ev_refs),
                            ApprovalStatus.PENDING.value,
                            now,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO action_idempotency
                        (idempotency_key, investigation_id, agent_id, tool_name, target_id, status, created_at)
                        VALUES (?, ?, ?, ?, ?, 'PENDING_APPROVAL', ?)
                        """,
                        (
                            idem_key,
                            work_order.investigation_id,
                            agent_id,
                            tool_name,
                            target_id,
                            now,
                        ),
                    )

            is_duplicate_block = not c_idem["passed"]
            event_type = (
                "DUPLICATE_ACTION_BLOCKED"
                if is_duplicate_block
                else "ACTION_CONTROL_GATE_DECISION"
            )
            self.audit.log_event(
                event_type=event_type,
                summary=f"Gate returned {decision.value} for {agent_id} -> {tool_name}({target_id})",
                details={
                    "decision_id": decision_id,
                    "approval_id": approval_id,
                    "work_order_id": work_order.work_order_id,
                    "tool_name": tool_name,
                    "target_type": target_type,
                    "target_id": target_id,
                    "risk_level": risk_level.value,
                    "idempotency_key": idem_key,
                    "evidence_refs": ev_refs,
                    "reason": reason,
                    "checks": checks,
                },
                investigation_id=work_order.investigation_id,
                agent_id=agent_id,
                decision=decision.value,
            )

        return GateEvaluationResult(
            decision_id=decision_id,
            investigation_id=work_order.investigation_id,
            work_order_id=work_order.work_order_id,
            agent_id=agent_id,
            tool_name=tool_name,
            target_type=target_type,
            target_id=target_id,
            decision=decision,
            risk_level=risk_level,
            idempotency_key=idem_key,
            checks=checks,
            reason=reason,
            evidence_refs=ev_refs,
            approval_id=approval_id,
            created_at=now,
        )
