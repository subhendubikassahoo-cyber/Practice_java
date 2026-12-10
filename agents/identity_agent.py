"""Identity Agent: analyzes user profiles, roles, permissions, and privilege escalations."""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from agents.base import BaseWorkerAgent
from core.evidence import Claim, EvidenceBundle, EvidenceItem, ToolExecutionRecord, save_evidence_bundle
from core.resource_manager import WorkerBudgetTracker
from core.work_order import WorkOrder


class IdentityAgent(BaseWorkerAgent):
    """Analyzes IAM roles, permissions, and account compromise indicators."""

    agent_id = "identity_agent"
    agent_name = "Identity Agent"

    def execute(
        self, work_order: WorkOrder, options: Optional[Dict[str, Any]] = None
    ) -> EvidenceBundle:
        opts = options or {}
        tracker = WorkerBudgetTracker(work_order, self.audit)
        self._update_agent_state(
            status="RUNNING",
            current_task=work_order.goal,
            investigation_id=work_order.investigation_id,
            tracker=tracker,
            permissions=work_order.allowed_tools,
        )

        target_user = next((s for s in work_order.allowed_target_scope if s.startswith("USR-")), None)
        evidence_items: List[EvidenceItem] = []
        claims: List[Claim] = []
        assumptions: List[str] = []
        tool_history: List[ToolExecutionRecord] = []
        exec_status = "COMPLETED"
        stop_reason = "COMPLETED_SUCCESSFULLY"

        user_info: Optional[Dict[str, Any]] = None
        suspicious_perms: List[Dict[str, Any]] = []

        # 1. Read User Info
        if target_user:
            res_user = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="read_user_info",
                arguments={"user_id": target_user},
                tool_history=tool_history,
            )
            if res_user.get("status") == "BUDGET_EXHAUSTED":
                exec_status = "PARTIAL"
                stop_reason = res_user.get("reason", "BUDGET_EXHAUSTED")
            elif res_user.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
                user_info = res_user.get("data", {}).get("user")
                if user_info:
                    ev_id = f"EV-{user_info['user_id']}"
                    evidence_items.append(
                        EvidenceItem(
                            evidence_id=ev_id,
                            source_type="user_profile",
                            source_ref=user_info["user_id"],
                            timestamp=user_info.get("last_login_at") or "",
                            summary=(
                                f"User {user_info['username']} (role={user_info['role']}, "
                                f"priv={user_info['privilege_level']}, mfa={bool(user_info['mfa_enabled'])}, "
                                f"status={user_info['status']})"
                            ),
                            severity="MEDIUM" if not user_info["mfa_enabled"] else "INFO",
                            untrusted_source=True,
                        )
                    )

        # 2. Read Access Permissions
        if exec_status == "COMPLETED" and target_user:
            res_perms = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="read_access_permissions",
                arguments={"user_id": target_user},
                tool_history=tool_history,
            )
            if res_perms.get("status") == "BUDGET_EXHAUSTED":
                exec_status = "PARTIAL"
                stop_reason = res_perms.get("reason", "BUDGET_EXHAUSTED")
            elif res_perms.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
                perms = res_perms.get("data", {}).get("permissions", [])
                for p in perms:
                    is_susp = bool(p.get("suspicious"))
                    if is_susp:
                        suspicious_perms.append(p)
                    evidence_items.append(
                        EvidenceItem(
                            evidence_id=f"EV-{p['perm_id']}",
                            source_type="permission_record",
                            source_ref=p["perm_id"],
                            timestamp=p["granted_at"],
                            summary=(
                                f"Permission '{p['permission']}' granted by {p['granted_by']} "
                                f"({'SUSPICIOUS' if is_susp else 'NORMAL'}): {p['notes']}"
                            ),
                            severity="CRITICAL" if is_susp else "INFO",
                            untrusted_source=True,
                        )
                    )

        # Build Identity Claims strictly from collected evidence
        if suspicious_perms:
            refs = [f"EV-{p['perm_id']}" for p in suspicious_perms]
            claims.append(
                Claim(
                    claim_id=f"CLM-ID-{uuid.uuid4().hex[:6].upper()}",
                    statement=(
                        f"Unauthorized or suspicious privilege change(s) detected for {target_user}: "
                        f"{[p['permission'] for p in suspicious_perms]}."
                    ),
                    stance="COMPROMISED",
                    supporting_evidence_ids=refs,
                    confidence=0.94,
                )
            )
        elif user_info and not user_info.get("mfa_enabled"):
            claims.append(
                Claim(
                    claim_id=f"CLM-ID-{uuid.uuid4().hex[:6].upper()}",
                    statement=f"Account {user_info['username']} lacks MFA protection.",
                    stance="SUSPICIOUS",
                    supporting_evidence_ids=[f"EV-{user_info['user_id']}"],
                    confidence=0.75,
                )
            )
        elif evidence_items:
            claims.append(
                Claim(
                    claim_id=f"CLM-ID-{uuid.uuid4().hex[:6].upper()}",
                    statement=f"No unauthorized permission changes or IAM anomalies detected for {target_user}.",
                    stance="CLEAN",
                    supporting_evidence_ids=[ev.evidence_id for ev in evidence_items[:2]],
                    confidence=0.86,
                )
            )

        # Save bundle first so supporting_evidence is persisted before write gate checks
        avg_conf = round(sum(c.confidence for c in claims) / len(claims), 2) if claims else 0.0
        bundle = EvidenceBundle(
            agent_id=self.agent_id,
            investigation_id=work_order.investigation_id,
            work_order_id=work_order.work_order_id,
            claims=claims,
            supporting_evidence=evidence_items,
            assumptions=assumptions,
            confidence_score=avg_conf,
            tool_history=tool_history,
            execution_status=exec_status,
            stop_reason=stop_reason,
            budget_snapshot=tracker.snapshot(),
        )
        save_evidence_bundle(self.db, bundle)

        # Optional governed remediation requests (routed through ActionControlGate)
        ev_refs = [ev.source_ref for ev in evidence_items if ev.severity in ("HIGH", "CRITICAL", "MEDIUM")]
        if not ev_refs and evidence_items:
            ev_refs = [evidence_items[0].source_ref]

        if opts.get("request_revoke_sessions") and target_user and exec_status == "COMPLETED":
            idem = opts.get("idempotency_key")
            r1 = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="revoke_sessions",
                arguments={"user_id": target_user, "reason": "Revoke compromised sessions"},
                tool_history=tool_history,
                evidence_refs=ev_refs,
                idempotency_key=idem,
            )
            assumptions.append(f"Session revocation request outcome: {r1.get('status')} ({r1.get('decision')}).")

            if opts.get("duplicate_write_test"):
                r2 = self._call_tool(
                    work_order=work_order,
                    tracker=tracker,
                    tool_name="revoke_sessions",
                    arguments={"user_id": target_user, "reason": "Duplicate session revocation attempt"},
                    tool_history=tool_history,
                    evidence_refs=ev_refs,
                    idempotency_key=idem,
                )
                assumptions.append(
                    f"Duplicate write action check outcome: {r2.get('status')} - {r2.get('reason', '')}"
                )

        if opts.get("request_disable_account") and target_user and exec_status == "COMPLETED":
            r_dis = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="disable_account",
                arguments={"user_id": target_user, "reason": "High-risk compromise containment"},
                tool_history=tool_history,
                evidence_refs=ev_refs,
            )
            assumptions.append(
                f"Account disable request outcome: {r_dis.get('status')} "
                f"(approval_id={r_dis.get('approval_id', 'N/A')})."
            )

        if not claims and not evidence_items and exec_status == "COMPLETED":
            exec_status = "INSUFFICIENT_EVIDENCE"
            stop_reason = "NO_IDENTITY_RECORDS"

        findings_text = "; ".join(c.statement for c in claims) or stop_reason
        findings_text = self._maybe_llm_summarize(tracker, findings_text, evidence_items)

        bundle = EvidenceBundle(
            bundle_id=bundle.bundle_id,
            agent_id=self.agent_id,
            investigation_id=work_order.investigation_id,
            work_order_id=work_order.work_order_id,
            claims=claims,
            supporting_evidence=evidence_items,
            assumptions=assumptions,
            confidence_score=avg_conf,
            tool_history=tool_history,
            execution_status=exec_status,
            stop_reason=stop_reason,
            budget_snapshot=tracker.snapshot(),
        )
        save_evidence_bundle(self.db, bundle)
        self._update_agent_state(
            status="SAFE_STOPPED" if exec_status == "PARTIAL" else "COMPLETED",
            current_task="Finished identity analysis",
            investigation_id=work_order.investigation_id,
            tracker=tracker,
            latest_findings=findings_text,
            permissions=work_order.allowed_tools,
        )
        return bundle
