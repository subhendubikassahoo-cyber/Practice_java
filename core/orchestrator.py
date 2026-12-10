"""Clean modular orchestration engine for the Governed Multi-Agent Cybersecurity System."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from agents.supervisor import SupervisorAgent
from audit.audit_logger import AuditLogger
from core.evidence import load_evidence_bundles
from core.work_order import WorkOrderRegistry
from database.db import DatabaseManager
from database.models import InvestigationStatus
from database.seed_data import seed_simulated_data
from gateway.tool_gateway import ToolGateway
from policy.action_control_gate import ActionControlGate


class GovernanceOrchestrator:
    """Central service wiring database, audit log, work orders, gateway, gate, and agents."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db = DatabaseManager(db_path=db_path)
        seed_simulated_data(self.db)
        self.audit = AuditLogger(self.db)
        self.work_orders = WorkOrderRegistry(self.db)
        self.gate = ActionControlGate(self.db, self.audit)
        self.gateway = ToolGateway(self.db, self.audit, self.work_orders, self.gate)
        self.supervisor = SupervisorAgent(self.db, self.gateway, self.work_orders, self.audit)

    def create_investigation(
        self,
        title: str,
        description: str,
        target_user_id: Optional[str] = None,
        target_device_id: Optional[str] = None,
        scenario_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        inv_id = f"INV-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO investigations
                (investigation_id, title, description, target_user_id, target_device_id,
                 scenario_id, status, summary, final_report_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, '', '{}', ?, ?)
                """,
                (
                    inv_id,
                    title,
                    description,
                    target_user_id,
                    target_device_id,
                    scenario_id,
                    InvestigationStatus.PENDING.value,
                    now,
                    now,
                ),
            )
        self.audit.log_event(
            event_type="INVESTIGATION_REQUESTED",
            summary=f"Created investigation {inv_id}: {title}",
            details={
                "investigation_id": inv_id,
                "target_user_id": target_user_id,
                "target_device_id": target_device_id,
                "scenario_id": scenario_id,
            },
            investigation_id=inv_id,
            agent_id="supervisor_agent",
        )
        return self.get_investigation(inv_id)

    def run_investigation(
        self,
        investigation_id: str,
        worker_overrides: Optional[Dict[str, Dict[str, Any]]] = None,
        agent_options: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        report = self.supervisor.run_investigation(
            investigation_id=investigation_id,
            worker_overrides=worker_overrides,
            agent_options=agent_options,
        )
        return {
            "investigation": self.get_investigation(investigation_id),
            "report": report,
            "evidence_bundles": [b.model_dump() for b in load_evidence_bundles(self.db, investigation_id)],
        }

    def list_investigations(self) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM investigations ORDER BY created_at DESC"
            ).fetchall()
        return [self._format_investigation(r) for r in rows]

    def get_investigation(self, investigation_id: str) -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        if row is None:
            raise KeyError(f"Investigation '{investigation_id}' not found.")
        return self._format_investigation(row)

    def _format_investigation(self, row: Any) -> Dict[str, Any]:
        d = dict(row)
        d["final_report"] = json.loads(d.pop("final_report_json") or "{}")
        return d

    def list_agents(self) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute("SELECT * FROM agent_states ORDER BY agent_id ASC").fetchall()
        results = []
        for r in rows:
            item = dict(r)
            item["permissions"] = json.loads(item.pop("permissions_json") or "[]")
            item["remaining_budget"] = max(0, item["max_tool_calls"] - item["tool_calls_used"])
            results.append(item)
        return results

    def get_agent(self, agent_id: str) -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM agent_states WHERE agent_id = ?", (agent_id,)
            ).fetchone()
        if row is None:
            raise KeyError(f"Agent '{agent_id}' not found.")
        item = dict(row)
        item["permissions"] = json.loads(item.pop("permissions_json") or "[]")
        item["remaining_budget"] = max(0, item["max_tool_calls"] - item["tool_calls_used"])
        return item

    def list_policy_decisions(self, investigation_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            if investigation_id:
                rows = conn.execute(
                    "SELECT * FROM policy_decisions WHERE investigation_id = ? ORDER BY created_at DESC",
                    (investigation_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM policy_decisions ORDER BY created_at DESC LIMIT 200"
                ).fetchall()
        res = []
        for r in rows:
            d = dict(r)
            d["checks"] = json.loads(d.pop("checks_json") or "[]")
            d["evidence_refs"] = json.loads(d.pop("evidence_refs_json") or "[]")
            res.append(d)
        return res

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.db.connection() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_requests ORDER BY created_at DESC"
                ).fetchall()
        res = []
        for r in rows:
            d = dict(r)
            d["arguments"] = json.loads(d.pop("arguments_json") or "{}")
            d["evidence_refs"] = json.loads(d.pop("evidence_refs_json") or "[]")
            d["execution_result"] = (
                json.loads(d["execution_result_json"]) if d["execution_result_json"] else None
            )
            d.pop("execution_result_json", None)
            res.append(d)
        return res

    def get_evidence(self, investigation_id: str) -> List[Dict[str, Any]]:
        return [b.model_dump() for b in load_evidence_bundles(self.db, investigation_id)]

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        with self.db.connection() as conn:
            total_inv = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
            active_inv = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE status IN ('PENDING', 'RUNNING', 'AWAITING_APPROVAL')"
            ).fetchone()[0]
            completed_inv = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE status = 'COMPLETED'"
            ).fetchone()[0]
            blocked_actions = conn.execute(
                "SELECT COUNT(*) FROM policy_decisions WHERE decision = 'BLOCK'"
            ).fetchone()[0]
            pending_approvals = conn.execute(
                "SELECT COUNT(*) FROM approval_requests WHERE status = 'PENDING'"
            ).fetchone()[0]
            budget_events = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE event_type = 'BUDGET_EXHAUSTED'"
            ).fetchone()[0]
            prompt_injections = conn.execute(
                "SELECT COUNT(*) FROM audit_log WHERE event_type = 'PROMPT_INJECTION_DETECTED'"
            ).fetchone()[0]
            sim_users_count = conn.execute("SELECT COUNT(*) FROM sim_users").fetchone()[0]
            sim_devices_count = conn.execute("SELECT COUNT(*) FROM sim_devices").fetchone()[0]

        return {
            "total_investigations": total_inv,
            "active_investigations": active_inv,
            "completed_investigations": completed_inv,
            "blocked_actions": blocked_actions,
            "pending_approvals": pending_approvals,
            "budget_exhaustion_events": budget_events,
            "prompt_injections_detected": prompt_injections,
            "simulated_users": sim_users_count,
            "simulated_devices": sim_devices_count,
            "agents": self.list_agents(),
            "recent_events": self.audit.query_events(limit=20),
            "audit_integrity": self.audit.verify_integrity(),
        }
