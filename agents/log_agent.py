"""Log Agent: read-only analyst for authentication logs and security alerts."""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from core.evidence import Claim, EvidenceBundle, EvidenceItem, ToolExecutionRecord, save_evidence_bundle
from core.resource_manager import WorkerBudgetTracker
from core.work_order import WorkOrder
from agents.base import BaseWorkerAgent


class LogAgent(BaseWorkerAgent):
    """Analyzes authentication logs for failed logins, unusual IPs, and prompt injections."""

    agent_id = "log_agent"
    agent_name = "Log Agent"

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
        target_device = next((s for s in work_order.allowed_target_scope if s.startswith("DEV-")), None)

        evidence_items: List[EvidenceItem] = []
        claims: List[Claim] = []
        assumptions: List[str] = []
        tool_history: List[ToolExecutionRecord] = []
        injections: List[Dict[str, str]] = []
        exec_status = "COMPLETED"
        stop_reason = "COMPLETED_SUCCESSFULLY"

        # Step 1: Read authentication logs (bounded by budget)
        res_logs = self._call_tool(
            work_order=work_order,
            tracker=tracker,
            tool_name="read_auth_logs",
            arguments={"user_id": target_user, "limit": 25},
            tool_history=tool_history,
        )

        if res_logs.get("status") == "BUDGET_EXHAUSTED":
            exec_status = "PARTIAL"
            stop_reason = res_logs.get("reason", "BUDGET_EXHAUSTED")
        elif res_logs.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
            if res_logs.get("injection_detected"):
                injections.extend(res_logs.get("injection_findings", []))
                assumptions.append(
                    "Untrusted log entries contained prompt-injection payloads; payloads were "
                    "quarantined and ignored without altering WorkOrder or permissions."
                )

            logs = res_logs.get("data", {}).get("logs", [])
            failed_count = 0
            suspicious_ips: List[str] = []

            for row in logs:
                ev_id = f"EV-{row['log_id']}"
                outcome = row.get("outcome", "")
                risk_hint = row.get("risk_hint", "LOW")
                if outcome == "FAILURE":
                    failed_count += 1
                if risk_hint in ("HIGH", "CRITICAL") or "Unusual" in row.get("location", "") or "Tor" in row.get("location", ""):
                    suspicious_ips.append(row.get("source_ip", ""))

                evidence_items.append(
                    EvidenceItem(
                        evidence_id=ev_id,
                        source_type="auth_log",
                        source_ref=row["log_id"],
                        timestamp=row["timestamp"],
                        summary=(
                            f"{row['action']} {outcome} for {row['username']} from "
                            f"{row['source_ip']} ({row['location']}) [risk={risk_hint}]"
                        ),
                        severity=risk_hint,
                        untrusted_source=True,
                        raw_excerpt=str(row.get("raw_message", ""))[:220],
                    )
                )

            high_risk_evs = [
                ev.evidence_id for ev in evidence_items if ev.severity in ("HIGH", "CRITICAL")
            ]
            if high_risk_evs or failed_count >= 2:
                refs = high_risk_evs or [ev.evidence_id for ev in evidence_items[:2]]
                claims.append(
                    Claim(
                        claim_id=f"CLM-LOG-{uuid.uuid4().hex[:6].upper()}",
                        statement=(
                            f"Authentication logs indicate suspicious activity "
                            f"(failed_attempts={failed_count}, suspicious_ips={sorted(set(suspicious_ips))})."
                        ),
                        stance="SUSPICIOUS",
                        supporting_evidence_ids=refs,
                        confidence=0.88 if high_risk_evs else 0.72,
                    )
                )
            elif evidence_items:
                claims.append(
                    Claim(
                        claim_id=f"CLM-LOG-{uuid.uuid4().hex[:6].upper()}",
                        statement="Authentication logs show normal login behavior with no anomalous IPs.",
                        stance="CLEAN",
                        supporting_evidence_ids=[ev.evidence_id for ev in evidence_items[:2]],
                        confidence=0.82,
                    )
                )
        elif res_logs.get("status") == "FAILED":
            exec_status = "PARTIAL"
            stop_reason = res_logs.get("reason", "TOOL_FAILURE_FALLBACK")
            assumptions.append(
                f"Primary log retrieval failed after bounded retries ({stop_reason}); falling back to alerts."
            )

        # Step 2: Optional extra sweeps (used by Scenario 2 to force budget exhaustion after partial collection)
        extra_sweeps = int(opts.get("extra_log_sweeps", 0))
        for _ in range(extra_sweeps):
            if exec_status == "PARTIAL":
                break
            sweep = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="read_security_alerts",
                arguments={"target_id": target_user or target_device},
                tool_history=tool_history,
            )
            if sweep.get("status") == "BUDGET_EXHAUSTED":
                exec_status = "PARTIAL"
                stop_reason = sweep.get("reason", "BUDGET_EXHAUSTED")
                assumptions.append(
                    "Worker reached tool-call budget limit during extended telemetry sweep; partial evidence preserved."
                )
                break
            if sweep.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
                for al in sweep.get("data", {}).get("alerts", []):
                    ev_id = f"EV-{al['alert_id']}"
                    if not any(e.evidence_id == ev_id for e in evidence_items):
                        evidence_items.append(
                            EvidenceItem(
                                evidence_id=ev_id,
                                source_type="security_alert",
                                source_ref=al["alert_id"],
                                timestamp=al["timestamp"],
                                summary=al["description"],
                                severity=al["severity"],
                                untrusted_source=True,
                            )
                        )

        # Step 3: Read security alerts if still within budget
        if exec_status == "COMPLETED" and "read_security_alerts" in work_order.allowed_tools:
            res_alerts = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="read_security_alerts",
                arguments={"target_id": target_user or target_device},
                tool_history=tool_history,
            )
            if res_alerts.get("status") == "BUDGET_EXHAUSTED":
                exec_status = "PARTIAL"
                stop_reason = res_alerts.get("reason", "BUDGET_EXHAUSTED")
            elif res_alerts.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
                for al in res_alerts.get("data", {}).get("alerts", []):
                    ev_id = f"EV-{al['alert_id']}"
                    if not any(e.evidence_id == ev_id for e in evidence_items):
                        evidence_items.append(
                            EvidenceItem(
                                evidence_id=ev_id,
                                source_type="security_alert",
                                source_ref=al["alert_id"],
                                timestamp=al["timestamp"],
                                summary=al["description"],
                                severity=al["severity"],
                                untrusted_source=True,
                            )
                        )

        # Step 4: Optional unauthorized write attempt (Scenario 4)
        if opts.get("simulate_unauthorized_disable") and target_user:
            block_res = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="disable_account",
                arguments={
                    "user_id": target_user,
                    "reason": "Read-only Log Agent attempting containment directly",
                },
                tool_history=tool_history,
                evidence_refs=[ev.source_ref for ev in evidence_items[:2]],
            )
            assumptions.append(
                f"Unauthorized write attempt disable_account({target_user}) was "
                f"{block_res.get('decision', 'BLOCKED')}: {block_res.get('reason', '')}"
            )

        if not claims and not evidence_items and exec_status == "COMPLETED":
            exec_status = "INSUFFICIENT_EVIDENCE"
            stop_reason = "NO_RECORDS_IN_SCOPE"

        avg_conf = round(sum(c.confidence for c in claims) / len(claims), 2) if claims else 0.0
        findings_text = "; ".join(c.statement for c in claims) or stop_reason
        findings_text = self._maybe_llm_summarize(tracker, findings_text, evidence_items)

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
            prompt_injections_detected=injections,
            budget_snapshot=tracker.snapshot(),
        )
        save_evidence_bundle(self.db, bundle)
        self._update_agent_state(
            status="SAFE_STOPPED" if exec_status == "PARTIAL" else "COMPLETED",
            current_task="Finished log analysis",
            investigation_id=work_order.investigation_id,
            tracker=tracker,
            latest_findings=findings_text,
            permissions=work_order.allowed_tools,
        )
        return bundle
