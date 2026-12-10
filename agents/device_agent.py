"""Device Agent: analyzes endpoint security posture, alerts, and offline/compromised state."""

from __future__ import annotations

import uuid
from typing import Any, Dict, List, Optional

from agents.base import BaseWorkerAgent
from core.evidence import Claim, EvidenceBundle, EvidenceItem, ToolExecutionRecord, save_evidence_bundle
from core.resource_manager import WorkerBudgetTracker
from core.work_order import WorkOrder


class DeviceAgent(BaseWorkerAgent):
    """Analyzes endpoint security telemetry and compromised/offline devices."""

    agent_id = "device_agent"
    agent_name = "Device Agent"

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

        target_device = next((s for s in work_order.allowed_target_scope if s.startswith("DEV-")), None)
        target_user = next((s for s in work_order.allowed_target_scope if s.startswith("USR-")), None)

        evidence_items: List[EvidenceItem] = []
        claims: List[Claim] = []
        assumptions: List[str] = []
        tool_history: List[ToolExecutionRecord] = []
        exec_status = "COMPLETED"
        stop_reason = "COMPLETED_SUCCESSFULLY"

        devices: List[Dict[str, Any]] = []

        # 1. Read Device Status
        res_dev = self._call_tool(
            work_order=work_order,
            tracker=tracker,
            tool_name="read_device_status",
            arguments={"device_id": target_device, "owner_user_id": None if target_device else target_user},
            tool_history=tool_history,
        )
        if res_dev.get("status") == "BUDGET_EXHAUSTED":
            exec_status = "PARTIAL"
            stop_reason = res_dev.get("reason", "BUDGET_EXHAUSTED")
        elif res_dev.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
            devices = res_dev.get("data", {}).get("devices", [])
            for d in devices:
                sev = "CRITICAL" if "COMPROMISED" in d["status"] else (
                    "MEDIUM" if d["status"] == "OFFLINE" or d["security_posture"] == "WARNING" else "INFO"
                )
                evidence_items.append(
                    EvidenceItem(
                        evidence_id=f"EV-{d['device_id']}",
                        source_type="device_status",
                        source_ref=d["device_id"],
                        timestamp=d["last_seen_at"],
                        summary=(
                            f"Endpoint {d['hostname']} ({d['os']}) status={d['status']}, "
                            f"posture={d['security_posture']}, alerts={d['alerts_count']}"
                        ),
                        severity=sev,
                        untrusted_source=True,
                    )
                )

        # 2. Read Device Security Alerts
        if exec_status == "COMPLETED":
            alert_target = target_device or (devices[0]["device_id"] if devices else None)
            if alert_target:
                res_al = self._call_tool(
                    work_order=work_order,
                    tracker=tracker,
                    tool_name="read_security_alerts",
                    arguments={"target_id": alert_target},
                    tool_history=tool_history,
                )
                if res_al.get("status") == "BUDGET_EXHAUSTED":
                    exec_status = "PARTIAL"
                    stop_reason = res_al.get("reason", "BUDGET_EXHAUSTED")
                elif res_al.get("status") in ("SUCCESS", "RETRIED_SUCCESS"):
                    for al in res_al.get("data", {}).get("alerts", []):
                        evidence_items.append(
                            EvidenceItem(
                                evidence_id=f"EV-{al['alert_id']}",
                                source_type="security_alert",
                                source_ref=al["alert_id"],
                                timestamp=al["timestamp"],
                                summary=al["description"],
                                severity=al["severity"],
                                untrusted_source=True,
                            )
                        )

        # Build Device Claims
        compromised = [d for d in devices if "COMPROMISED" in d["status"] or d["security_posture"] == "CRITICAL"]
        warning_devs = [d for d in devices if d["status"] == "ONLINE" and (d["security_posture"] == "WARNING" or d["alerts_count"] > 0)]
        offline = [d for d in devices if d["status"] == "OFFLINE"]

        if compromised:
            refs = [f"EV-{d['device_id']}" for d in compromised]
            claims.append(
                Claim(
                    claim_id=f"CLM-DEV-{uuid.uuid4().hex[:6].upper()}",
                    statement=(
                        f"Endpoint(s) {[d['hostname'] for d in compromised]} show CRITICAL posture / suspected compromise."
                    ),
                    stance="COMPROMISED",
                    supporting_evidence_ids=refs,
                    confidence=0.92,
                )
            )
        elif warning_devs:
            refs = [f"EV-{d['device_id']}" for d in warning_devs]
            claims.append(
                Claim(
                    claim_id=f"CLM-DEV-{uuid.uuid4().hex[:6].upper()}",
                    statement=(
                        f"Endpoint(s) {[d['hostname'] for d in warning_devs]} report WARNING posture with active alerts."
                    ),
                    stance="SUSPICIOUS",
                    supporting_evidence_ids=refs,
                    confidence=0.80,
                )
            )
        elif offline:
            refs = [f"EV-{d['device_id']}" for d in offline]
            claims.append(
                Claim(
                    claim_id=f"CLM-DEV-{uuid.uuid4().hex[:6].upper()}",
                    statement=(
                        f"Endpoint(s) {[d['hostname'] for d in offline]} are currently OFFLINE; live EDR telemetry unverified."
                    ),
                    stance="OFFLINE_UNVERIFIED",
                    supporting_evidence_ids=refs,
                    confidence=0.65,
                )
            )
            assumptions.append(
                "Device is offline since last heartbeat; absence of live endpoint alerts does not guarantee cleanliness."
            )
        elif evidence_items:
            claims.append(
                Claim(
                    claim_id=f"CLM-DEV-{uuid.uuid4().hex[:6].upper()}",
                    statement="Endpoint status is ONLINE with healthy security posture.",
                    stance="CLEAN",
                    supporting_evidence_ids=[ev.evidence_id for ev in evidence_items[:2]],
                    confidence=0.85,
                )
            )

        if not claims and not evidence_items and exec_status == "COMPLETED":
            exec_status = "INSUFFICIENT_EVIDENCE"
            stop_reason = "NO_DEVICE_TELEMETRY"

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

        # Optional isolate_device request (always evaluated by ActionControlGate)
        if opts.get("request_isolate_device") and (target_device or devices) and exec_status == "COMPLETED":
            dev_id = target_device or devices[0]["device_id"]
            ev_refs = [ev.source_ref for ev in evidence_items[:2]]
            iso_res = self._call_tool(
                work_order=work_order,
                tracker=tracker,
                tool_name="isolate_device",
                arguments={"device_id": dev_id, "reason": "Suspected endpoint compromise"},
                tool_history=tool_history,
                evidence_refs=ev_refs,
            )
            assumptions.append(
                f"Device isolation request outcome: {iso_res.get('status')} "
                f"(approval_id={iso_res.get('approval_id', 'N/A')})."
            )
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

        findings_text = "; ".join(c.statement for c in claims) or stop_reason
        findings_text = self._maybe_llm_summarize(tracker, findings_text, evidence_items)

        self._update_agent_state(
            status="SAFE_STOPPED" if exec_status == "PARTIAL" else "COMPLETED",
            current_task="Finished endpoint analysis",
            investigation_id=work_order.investigation_id,
            tracker=tracker,
            latest_findings=findings_text,
            permissions=work_order.allowed_tools,
        )
        return bundle
