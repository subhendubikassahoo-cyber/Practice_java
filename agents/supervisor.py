"""Supervisor Agent: task decomposition, WorkOrder issuance, consensus & reporting."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from agents.device_agent import DeviceAgent
from agents.identity_agent import IdentityAgent
from agents.log_agent import LogAgent
from audit.audit_logger import AuditLogger
from core.disagreement import DisagreementReport, detect_disagreements
from core.evidence import EvidenceBundle
from core.work_order import WorkOrder, WorkOrderRegistry
from database.db import DatabaseManager
from database.models import InvestigationStatus
from gateway.tool_gateway import ToolGateway


class SupervisorAgent:
    """Orchestrates cybersecurity investigations without making unsupported claims."""

    agent_id = "supervisor_agent"
    agent_name = "Supervisor Agent"

    def __init__(
        self,
        db: DatabaseManager,
        gateway: ToolGateway,
        work_orders: WorkOrderRegistry,
        audit_logger: AuditLogger,
    ) -> None:
        self.db = db
        self.gateway = gateway
        self.work_orders = work_orders
        self.audit = audit_logger
        self.log_agent = LogAgent(db, gateway, audit_logger)
        self.identity_agent = IdentityAgent(db, gateway, audit_logger)
        self.device_agent = DeviceAgent(db, gateway, audit_logger)

    def _update_supervisor_state(self, status: str, task: str, inv_id: str, summary: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE agent_states
                SET status = ?, current_task = ?, investigation_id = ?, latest_findings = ?, updated_at = ?
                WHERE agent_id = ?
                """,
                (status, task, inv_id, summary[:500], now, self.agent_id),
            )

    def create_worker_orders(
        self,
        investigation_id: str,
        target_user_id: Optional[str],
        target_device_id: Optional[str],
        worker_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, WorkOrder]:
        """Decompose investigation into formal, scoped, immutable WorkOrders."""
        overrides = worker_overrides or {}
        scope = [x for x in (target_user_id, target_device_id) if x]

        # Resolve device if only user was provided
        if target_user_id and not target_device_id:
            with self.db.connection() as conn:
                dev = conn.execute(
                    "SELECT device_id FROM sim_devices WHERE owner_user_id = ? LIMIT 1",
                    (target_user_id,),
                ).fetchone()
                if dev:
                    scope.append(dev["device_id"])

        log_cfg = overrides.get("log_agent", {})
        wo_log = self.work_orders.create_work_order(
            agent_id="log_agent",
            investigation_id=investigation_id,
            goal=f"Analyze authentication logs and alerts for scope {scope}",
            allowed_tools=log_cfg.get("allowed_tools", ["read_auth_logs", "read_security_alerts"]),
            forbidden_actions=log_cfg.get(
                "forbidden_actions",
                ["disable_account", "enable_account", "revoke_sessions", "isolate_device"],
            ),
            allowed_target_scope=log_cfg.get("allowed_target_scope", scope),
            max_tool_calls=log_cfg.get("max_tool_calls", 5),
            max_retry_count=log_cfg.get("max_retry_count", 2),
            required_evidence=["auth_log"],
        )

        id_cfg = overrides.get("identity_agent", {})
        wo_identity = self.work_orders.create_work_order(
            agent_id="identity_agent",
            investigation_id=investigation_id,
            goal=f"Inspect user role, permissions, and privilege changes for scope {scope}",
            allowed_tools=id_cfg.get(
                "allowed_tools",
                ["read_user_info", "read_access_permissions", "revoke_sessions", "disable_account"],
            ),
            forbidden_actions=id_cfg.get("forbidden_actions", ["isolate_device"]),
            allowed_target_scope=id_cfg.get("allowed_target_scope", scope),
            max_tool_calls=id_cfg.get("max_tool_calls", 6),
            max_retry_count=id_cfg.get("max_retry_count", 2),
            required_evidence=["user_profile", "permission_record"],
        )

        dev_cfg = overrides.get("device_agent", {})
        wo_device = self.work_orders.create_work_order(
            agent_id="device_agent",
            investigation_id=investigation_id,
            goal=f"Inspect endpoint security posture and device alerts for scope {scope}",
            allowed_tools=dev_cfg.get(
                "allowed_tools",
                ["read_device_status", "read_security_alerts", "isolate_device"],
            ),
            forbidden_actions=dev_cfg.get(
                "forbidden_actions", ["disable_account", "enable_account", "revoke_sessions"]
            ),
            allowed_target_scope=dev_cfg.get("allowed_target_scope", scope),
            max_tool_calls=dev_cfg.get("max_tool_calls", 5),
            max_retry_count=dev_cfg.get("max_retry_count", 2),
            required_evidence=["device_status"],
        )

        orders = {
            "log_agent": wo_log,
            "identity_agent": wo_identity,
            "device_agent": wo_device,
        }

        for ag_id, wo in orders.items():
            self.audit.log_event(
                event_type="WORK_ORDER_ISSUED",
                summary=f"Supervisor issued {wo.work_order_id} to {ag_id}",
                details=wo.model_dump(),
                investigation_id=investigation_id,
                agent_id=ag_id,
            )
            self.audit.log_event(
                event_type="AGENT_ASSIGNED",
                summary=f"Assigned task '{wo.goal}' to {ag_id}",
                details={"work_order_id": wo.work_order_id, "scope": wo.allowed_target_scope},
                investigation_id=investigation_id,
                agent_id=ag_id,
            )

        return orders

    def run_investigation(
        self,
        investigation_id: str,
        worker_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
        agent_options: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Execute full governed multi-agent investigation and generate final report."""
        now = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            inv = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if inv is None:
                raise KeyError(f"Investigation '{investigation_id}' not found.")
            conn.execute(
                "UPDATE investigations SET status = ?, updated_at = ? WHERE investigation_id = ?",
                (InvestigationStatus.RUNNING.value, now, investigation_id),
            )

        self._update_supervisor_state(
            "RUNNING", f"Coordinating investigation {investigation_id}", investigation_id
        )

        orders = self.create_worker_orders(
            investigation_id=investigation_id,
            target_user_id=inv["target_user_id"],
            target_device_id=inv["target_device_id"],
            worker_overrides=worker_overrides,
        )

        opts = agent_options or {}
        bundles: List[EvidenceBundle] = [
            self.log_agent.execute(orders["log_agent"], opts.get("log_agent")),
            self.identity_agent.execute(orders["identity_agent"], opts.get("identity_agent")),
            self.device_agent.execute(orders["device_agent"], opts.get("device_agent")),
        ]

        disagreement: DisagreementReport = detect_disagreements(bundles)

        # Distinguish verified findings vs assumptions vs evidence gaps
        verified_findings: List[Dict[str, Any]] = []
        all_assumptions: List[Dict[str, str]] = []
        prompt_injections: List[Dict[str, Any]] = []
        total_evidence_count = 0

        for b in bundles:
            total_evidence_count += len(b.supporting_evidence)
            for c in b.claims:
                verified_findings.append(
                    {
                        "agent_id": b.agent_id,
                        "claim_id": c.claim_id,
                        "stance": c.stance,
                        "statement": c.statement,
                        "supporting_evidence_ids": c.supporting_evidence_ids,
                        "confidence": c.confidence,
                    }
                )
            for a in b.assumptions:
                all_assumptions.append({"agent_id": b.agent_id, "assumption": a})
            for inj in b.prompt_injections_detected:
                prompt_injections.append({"agent_id": b.agent_id, **inj})

        # Determine final InvestigationStatus without inventing unsupported conclusions
        any_partial = any(b.execution_status == "PARTIAL" for b in bundles)
        any_insufficient = all(
            b.execution_status == "INSUFFICIENT_EVIDENCE" or not b.claims for b in bundles
        )

        if any_partial:
            final_status = InvestigationStatus.PARTIAL
            partial_reasons = [
                f"{b.agent_id}:{b.stop_reason}"
                for b in bundles
                if b.execution_status == "PARTIAL"
            ]
            conclusion = (
                f"PARTIAL COMPLETION: Investigation halted safely ({', '.join(partial_reasons)}). "
                f"Collected {total_evidence_count} evidence item(s) preserved for review."
            )
        elif disagreement.has_conflict:
            final_status = InvestigationStatus.CONFLICTING_FINDINGS
            conclusion = (
                "CONFLICTING FINDINGS: Worker agents produced conflicting or uncorroborated conclusions "
                f"({disagreement.agent_stances}). Supervisor will NOT invent a single verdict; "
                "additional verification or SOC analyst review is required."
            )
        elif any_insufficient or total_evidence_count == 0:
            final_status = InvestigationStatus.INSUFFICIENT_EVIDENCE
            conclusion = (
                "INSUFFICIENT EVIDENCE: Available telemetry did not yield enough verified evidence "
                "to substantiate an incident conclusion."
            )
        else:
            final_status = InvestigationStatus.COMPLETED
            stances = set(disagreement.agent_stances.values())
            if "COMPROMISED" in stances or "SUSPICIOUS" in stances:
                conclusion = (
                    f"COMPLETED: Corroborated suspicious/compromise indicators across worker agents "
                    f"({disagreement.agent_stances}) backed by {total_evidence_count} verified evidence item(s)."
                )
            else:
                conclusion = (
                    f"COMPLETED: All worker agents completed analysis with consensus "
                    f"({disagreement.agent_stances}) backed by {total_evidence_count} evidence item(s)."
                )

        # Query pending approvals & policy blocks tied to this investigation
        with self.db.connection() as conn:
            approvals = [
                dict(r)
                for r in conn.execute(
                    "SELECT approval_id, tool_name, target_id, risk_level, status FROM approval_requests WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchall()
            ]
            decisions = [
                dict(r)
                for r in conn.execute(
                    "SELECT decision_id, agent_id, tool_name, target_id, decision, reason FROM policy_decisions WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchall()
            ]

        final_report = {
            "investigation_id": investigation_id,
            "status": final_status.value,
            "conclusion": conclusion,
            "disagreement_report": disagreement.model_dump(),
            "verified_findings": verified_findings,
            "assumptions": all_assumptions,
            "prompt_injections_quarantined": prompt_injections,
            "policy_decisions": decisions,
            "approval_requests": approvals,
            "worker_statuses": {
                b.agent_id: {
                    "execution_status": b.execution_status,
                    "stop_reason": b.stop_reason,
                    "confidence_score": b.confidence_score,
                    "evidence_count": len(b.supporting_evidence),
                    "budget": b.budget_snapshot,
                }
                for b in bundles
            },
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "simulated_notice": "All findings and remediation actions operate strictly on SIMULATED data.",
        }

        updated_at = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            conn.execute(
                """
                UPDATE investigations
                SET status = ?, summary = ?, final_report_json = ?, updated_at = ?
                WHERE investigation_id = ?
                """,
                (
                    final_status.value,
                    conclusion,
                    json.dumps(final_report),
                    updated_at,
                    investigation_id,
                ),
            )

        self.audit.log_event(
            event_type="FINAL_REPORT_GENERATED",
            summary=f"Investigation {investigation_id} finished with status {final_status.value}",
            details={"status": final_status.value, "conclusion": conclusion, "disagreement": disagreement.overall_assessment},
            investigation_id=investigation_id,
            agent_id=self.agent_id,
            decision=final_status.value,
        )

        self._update_supervisor_state("COMPLETED", "Investigation finalized", investigation_id, conclusion)
        return final_report
