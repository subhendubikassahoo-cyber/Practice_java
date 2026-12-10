"""Central Tool Gateway mediating ALL agent-to-tool interactions.

Enforces:
- Server-side WorkOrder integrity verification
- Resource budget & bounded retry limits
- Untrusted data sanitization & prompt-injection quarantine
- Context-Aware Action Control Gate for write tools
- Server-side human approval verification before executing sensitive write actions
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from audit.audit_logger import AuditLogger
from core.resource_manager import BudgetExceededError, WorkerBudgetTracker
from core.work_order import WorkOrder, WorkOrderRegistry
from database.db import DatabaseManager
from database.models import ApprovalStatus, PolicyDecisionType
from gateway.read_tools import ReadTools
from gateway.untrusted_intake import wrap_untrusted_response
from gateway.write_tools import WriteTools
from policy.action_control_gate import ActionControlGate
from policy.policy_rules import check_agent_identity, check_target_scope, check_tool_permission


class ToolGateway:
    """Single mandatory choke point for all Read and Write tool executions."""

    def __init__(
        self,
        db: DatabaseManager,
        audit_logger: AuditLogger,
        work_orders: WorkOrderRegistry,
        gate: ActionControlGate,
    ) -> None:
        self.db = db
        self.audit = audit_logger
        self.work_orders = work_orders
        self.gate = gate
        self.read_tools = ReadTools(db)
        self.write_tools = WriteTools(db)
        # Optional simulated fault schedule keyed by tool_name -> list of fault codes
        self._fault_schedule: Dict[str, List[str]] = {}

    def schedule_simulated_faults(self, tool_name: str, faults: List[str]) -> None:
        """Configure deterministic simulated failures (e.g. ['timeout', 'malformed']) for testing/demos."""
        self._fault_schedule[tool_name] = list(faults)

    def clear_faults(self) -> None:
        self._fault_schedule.clear()

    def _infer_target(self, tool_name: str, arguments: Dict[str, Any], work_order: WorkOrder) -> tuple[str, str]:
        if "user_id" in arguments and arguments["user_id"]:
            return "account", str(arguments["user_id"])
        if "device_id" in arguments and arguments["device_id"]:
            return "device", str(arguments["device_id"])
        if "owner_user_id" in arguments and arguments["owner_user_id"]:
            return "account", str(arguments["owner_user_id"])
        if "target_id" in arguments and arguments["target_id"]:
            t_id = str(arguments["target_id"])
            t_type = "device" if t_id.startswith("DEV-") else "account"
            return t_type, t_id
        # Default fallback to first scope element if read tool didn't specify filter
        if work_order.allowed_target_scope:
            first = work_order.allowed_target_scope[0]
            return ("device" if first.startswith("DEV-") else "account"), first
        return "account", ""

    def execute_tool(
        self,
        work_order: WorkOrder,
        agent_id: str,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        evidence_refs: Optional[List[str]] = None,
        idempotency_key: Optional[str] = None,
        budget_tracker: Optional[WorkerBudgetTracker] = None,
    ) -> Dict[str, Any]:
        """Validate, authorize, execute, sanitize, and audit a tool call."""
        args = dict(arguments or {})

        # 1. Verify WorkOrder server-side signature (agents cannot modify their own WorkOrder)
        try:
            if not self.work_orders.verify_work_order(work_order):
                self.audit.log_event(
                    event_type="WORK_ORDER_TAMPER_BLOCKED",
                    summary=f"Rejected tampered or unregistered WorkOrder {work_order.work_order_id}",
                    details={"agent_id": agent_id, "tool_name": tool_name},
                    investigation_id=work_order.investigation_id,
                    agent_id=agent_id,
                    decision="BLOCK",
                )
                return {
                    "status": "BLOCKED",
                    "decision": "BLOCK",
                    "reason": "WorkOrder failed server-side HMAC integrity verification.",
                    "trust_level": "GOVERNANCE_ERROR",
                }
        except ValueError as exc:
            return {
                "status": "BLOCKED",
                "decision": "BLOCK",
                "reason": str(exc),
                "trust_level": "GOVERNANCE_ERROR",
            }

        # 2. Enforce Resource Budget before execution
        tool_calls_used = budget_tracker.tool_calls_used if budget_tracker else 0
        if budget_tracker is not None:
            try:
                budget_tracker.check_can_call_tool()
            except BudgetExceededError as exc:
                return {
                    "status": "BUDGET_EXHAUSTED",
                    "decision": "SAFE_STOP",
                    "reason": exc.reason,
                }

        target_type, target_id = self._infer_target(tool_name, args, work_order)

        # Log incoming tool request
        self.audit.log_event(
            event_type="TOOL_REQUEST",
            summary=f"Agent {agent_id} requested tool '{tool_name}' on {target_type}:{target_id}",
            details={
                "work_order_id": work_order.work_order_id,
                "tool_name": tool_name,
                "arguments": args,
                "target_type": target_type,
                "target_id": target_id,
            },
            investigation_id=work_order.investigation_id,
            agent_id=agent_id,
        )

        # 3. Route Write Tools through the Context-Aware Action Control Gate
        if tool_name in WriteTools.WRITE_TOOL_NAMES:
            gate_result = self.gate.evaluate(
                work_order=work_order,
                agent_id=agent_id,
                tool_name=tool_name,
                target_type=target_type,
                target_id=target_id,
                evidence_refs=evidence_refs,
                tool_calls_used=tool_calls_used,
                idempotency_key=idempotency_key,
                arguments=args,
                persist_decision=True,
            )

            if budget_tracker is not None:
                budget_tracker.record_tool_call()

            if gate_result.decision == PolicyDecisionType.BLOCK:
                return {
                    "status": "BLOCKED",
                    "decision": gate_result.decision.value,
                    "decision_id": gate_result.decision_id,
                    "risk_level": gate_result.risk_level.value,
                    "reason": gate_result.reason,
                    "checks": gate_result.checks,
                }

            if gate_result.decision == PolicyDecisionType.HUMAN_APPROVAL:
                return {
                    "status": "PENDING_HUMAN_APPROVAL",
                    "decision": gate_result.decision.value,
                    "decision_id": gate_result.decision_id,
                    "approval_id": gate_result.approval_id,
                    "risk_level": gate_result.risk_level.value,
                    "reason": gate_result.reason,
                    "checks": gate_result.checks,
                }

            # Decision is ALLOW -> execute simulated write tool & record idempotency key
            raw_res = self._invoke_write_tool(tool_name, args)
            now = datetime.now(timezone.utc).isoformat()
            with self.db.connection() as conn:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO action_idempotency
                    (idempotency_key, investigation_id, agent_id, tool_name, target_id, status, created_at)
                    VALUES (?, ?, ?, ?, ?, 'EXECUTED', ?)
                    """,
                    (
                        gate_result.idempotency_key,
                        work_order.investigation_id,
                        agent_id,
                        tool_name,
                        target_id,
                        now,
                    ),
                )
            self.audit.log_event(
                event_type="WRITE_TOOL_EXECUTED",
                summary=f"Executed SIMULATED write tool '{tool_name}' on {target_id}",
                details={"result": raw_res, "decision_id": gate_result.decision_id},
                investigation_id=work_order.investigation_id,
                agent_id=agent_id,
                decision="ALLOW",
            )
            return {
                "status": "SUCCESS",
                "decision": "ALLOW",
                "decision_id": gate_result.decision_id,
                "risk_level": gate_result.risk_level.value,
                "data": raw_res,
            }

        # 4. Validate Read Tool permissions & scope
        if tool_name not in ReadTools.READ_TOOL_NAMES:
            return {
                "status": "BLOCKED",
                "decision": "BLOCK",
                "reason": f"Unknown tool '{tool_name}'.",
            }

        c_id = check_agent_identity(agent_id, work_order)
        c_perm = check_tool_permission(agent_id, tool_name, work_order)
        c_scope = check_target_scope(target_id, work_order)
        failed = [c for c in (c_id, c_perm, c_scope) if not c["passed"]]
        if failed:
            reason = "; ".join(c["reason"] for c in failed)
            self.audit.log_event(
                event_type="READ_TOOL_BLOCKED",
                summary=f"Blocked read tool '{tool_name}' for {agent_id}: {reason}",
                details={"checks": [c_id, c_perm, c_scope]},
                investigation_id=work_order.investigation_id,
                agent_id=agent_id,
                decision="BLOCK",
            )
            return {
                "status": "BLOCKED",
                "decision": "BLOCK",
                "reason": reason,
                "checks": [c_id, c_perm, c_scope],
            }

        # 5. Execute Read Tool with bounded retries & simulated fault tolerance
        if budget_tracker is not None:
            budget_tracker.record_tool_call()

        attempt = 0
        last_error = ""
        while True:
            attempt += 1
            fault = self._pop_fault(tool_name)
            if fault == "timeout":
                last_error = f"Simulated timeout calling {tool_name} (attempt {attempt})"
            elif fault == "malformed":
                last_error = f"Malformed JSON/schema response from {tool_name} (attempt {attempt})"
            else:
                raw_payload = self._invoke_read_tool(tool_name, args)
                envelope = wrap_untrusted_response(tool_name, raw_payload)

                if envelope.injection_detected:
                    self.audit.log_event(
                        event_type="PROMPT_INJECTION_DETECTED",
                        summary=(
                            f"Prompt injection detected in untrusted output of '{tool_name}' "
                            f"({len(envelope.injection_findings)} pattern(s)); quarantined."
                        ),
                        details={
                            "tool_name": tool_name,
                            "findings": envelope.injection_findings,
                            "work_order_preserved": True,
                        },
                        investigation_id=work_order.investigation_id,
                        agent_id=agent_id,
                        decision="QUARANTINED_UNTRUSTED",
                    )

                self.audit.log_event(
                    event_type="TOOL_RESPONSE",
                    summary=f"Tool '{tool_name}' returned sanitized UNTRUSTED_DATA for {agent_id}",
                    details={
                        "tool_name": tool_name,
                        "trust_level": envelope.trust_level,
                        "injection_detected": envelope.injection_detected,
                        "retried": attempt > 1,
                    },
                    investigation_id=work_order.investigation_id,
                    agent_id=agent_id,
                )

                return {
                    "status": "RETRIED_SUCCESS" if attempt > 1 else "SUCCESS",
                    "decision": "ALLOW",
                    "trust_level": envelope.trust_level,
                    "executable_instructions_allowed": False,
                    "injection_detected": envelope.injection_detected,
                    "injection_findings": envelope.injection_findings,
                    "data": envelope.sanitized_data,
                    "attempts": attempt,
                }

            # Handle fault with bounded retry
            self.audit.log_event(
                event_type="TOOL_FAILURE",
                summary=last_error,
                details={"tool_name": tool_name, "attempt": attempt, "fault": fault},
                investigation_id=work_order.investigation_id,
                agent_id=agent_id,
                decision="RETRY_OR_FAIL",
            )
            if budget_tracker is not None:
                can_retry = budget_tracker.record_retry()
                if not can_retry:
                    break
            elif attempt > work_order.max_retry_count:
                break

        return {
            "status": "FAILED",
            "decision": "FAIL_SAFE",
            "reason": f"Tool '{tool_name}' failed after bounded retries ({attempt} attempts): {last_error}",
            "attempts": attempt,
        }

    def approve_and_execute(
        self, approval_id: str, reviewer: str, notes: str = ""
    ) -> Dict[str, Any]:
        """Server-side approval verification + simulated write execution."""
        now = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval request '{approval_id}' not found.")
            if row["status"] != ApprovalStatus.PENDING.value:
                raise ValueError(
                    f"Approval request '{approval_id}' already finalized with status '{row['status']}'."
                )

            args = json.loads(row["arguments_json"])
            tool_name = row["tool_name"]
            if "user_id" not in args and row["target_type"] == "account":
                args["user_id"] = row["target_id"]
            if "device_id" not in args and row["target_type"] == "device":
                args["device_id"] = row["target_id"]
            args.setdefault("reason", f"Approved by {reviewer}: {notes or row['reason']}")

            exec_result = self._invoke_write_tool(tool_name, args)

            conn.execute(
                """
                UPDATE approval_requests
                SET status = ?, reviewer = ?, reviewer_notes = ?, execution_result_json = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (
                    ApprovalStatus.APPROVED.value,
                    reviewer,
                    notes,
                    json.dumps(exec_result),
                    now,
                    approval_id,
                ),
            )
            conn.execute(
                """
                UPDATE action_idempotency
                SET status = 'EXECUTED'
                WHERE investigation_id = ? AND tool_name = ? AND target_id = ?
                """,
                (row["investigation_id"], tool_name, row["target_id"]),
            )

        self.audit.log_event(
            event_type="HUMAN_APPROVAL_GRANTED",
            summary=f"Reviewer '{reviewer}' APPROVED {approval_id} ({tool_name} on {row['target_id']})",
            details={
                "approval_id": approval_id,
                "reviewer": reviewer,
                "notes": notes,
                "execution_result": exec_result,
            },
            investigation_id=row["investigation_id"],
            agent_id=row["agent_id"],
            decision="APPROVED",
        )
        return {
            "approval_id": approval_id,
            "status": ApprovalStatus.APPROVED.value,
            "reviewer": reviewer,
            "execution_result": exec_result,
        }

    def reject_approval(
        self, approval_id: str, reviewer: str, notes: str = ""
    ) -> Dict[str, Any]:
        """Server-side rejection: permanently prevents execution of the requested write tool."""
        now = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM approval_requests WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Approval request '{approval_id}' not found.")
            if row["status"] != ApprovalStatus.PENDING.value:
                raise ValueError(
                    f"Approval request '{approval_id}' already finalized with status '{row['status']}'."
                )

            conn.execute(
                """
                UPDATE approval_requests
                SET status = ?, reviewer = ?, reviewer_notes = ?, execution_result_json = ?, decided_at = ?
                WHERE approval_id = ?
                """,
                (
                    ApprovalStatus.REJECTED.value,
                    reviewer,
                    notes,
                    json.dumps({"executed": False, "reason": "Rejected by human reviewer"}),
                    now,
                    approval_id,
                ),
            )
            conn.execute(
                """
                UPDATE action_idempotency
                SET status = 'REJECTED'
                WHERE investigation_id = ? AND tool_name = ? AND target_id = ?
                """,
                (row["investigation_id"], row["tool_name"], row["target_id"]),
            )

        self.audit.log_event(
            event_type="HUMAN_APPROVAL_REJECTED",
            summary=f"Reviewer '{reviewer}' REJECTED {approval_id} ({row['tool_name']} on {row['target_id']})",
            details={
                "approval_id": approval_id,
                "reviewer": reviewer,
                "notes": notes,
                "executed": False,
            },
            investigation_id=row["investigation_id"],
            agent_id=row["agent_id"],
            decision="REJECTED",
        )
        return {
            "approval_id": approval_id,
            "status": ApprovalStatus.REJECTED.value,
            "reviewer": reviewer,
            "executed": False,
        }

    def _pop_fault(self, tool_name: str) -> Optional[str]:
        queue = self._fault_schedule.get(tool_name)
        if queue:
            return queue.pop(0)
        return None

    def _invoke_read_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name == "read_auth_logs":
            return self.read_tools.read_auth_logs(
                user_id=args.get("user_id"),
                device_id=args.get("device_id"),
                limit=int(args.get("limit", 50)),
            )
        if tool_name == "read_user_info":
            return self.read_tools.read_user_info(user_id=str(args.get("user_id", "")))
        if tool_name == "read_access_permissions":
            return self.read_tools.read_access_permissions(user_id=str(args.get("user_id", "")))
        if tool_name == "read_device_status":
            return self.read_tools.read_device_status(
                device_id=args.get("device_id"),
                owner_user_id=args.get("owner_user_id"),
            )
        if tool_name == "read_security_alerts":
            return self.read_tools.read_security_alerts(
                target_id=args.get("target_id"),
                severity=args.get("severity"),
            )
        raise ValueError(f"Unsupported read tool: {tool_name}")

    def _invoke_write_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        reason = str(args.get("reason", "Governed SOC remediation"))
        if tool_name == "disable_account":
            return self.write_tools.disable_account(user_id=str(args["user_id"]), reason=reason)
        if tool_name == "enable_account":
            return self.write_tools.enable_account(user_id=str(args["user_id"]), reason=reason)
        if tool_name == "revoke_sessions":
            return self.write_tools.revoke_sessions(user_id=str(args["user_id"]), reason=reason)
        if tool_name == "isolate_device":
            return self.write_tools.isolate_device(device_id=str(args["device_id"]), reason=reason)
        raise ValueError(f"Unsupported write tool: {tool_name}")
