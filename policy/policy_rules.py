"""Deterministic server-side policy rules (never delegated to an LLM)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from core.work_order import WorkOrder
from database.db import DatabaseManager
from database.models import RiskLevel
from gateway.write_tools import WriteTools

# Server-side authoritative RBAC map per agent identity.
# Agents cannot escalate beyond this map even if a WorkOrder were forged.
SERVER_AGENT_CAPABILITIES: Dict[str, Dict[str, Any]] = {
    "supervisor_agent": {
        "read_only": True,
        "allowed_tools": set(),
    },
    "log_agent": {
        "read_only": True,
        "allowed_tools": {"read_auth_logs", "read_security_alerts"},
    },
    "identity_agent": {
        "read_only": False,
        "allowed_tools": {
            "read_user_info",
            "read_access_permissions",
            "read_auth_logs",
            "revoke_sessions",
            "disable_account",
            "enable_account",
        },
    },
    "device_agent": {
        "read_only": False,
        "allowed_tools": {
            "read_device_status",
            "read_security_alerts",
            "isolate_device",
        },
    },
}


def check_agent_identity(agent_id: str, work_order: WorkOrder) -> Dict[str, Any]:
    if agent_id not in SERVER_AGENT_CAPABILITIES:
        return {
            "check": "agent_identity",
            "passed": False,
            "reason": f"Unknown agent identity '{agent_id}' rejected by server-side registry.",
        }
    if work_order.agent_id != agent_id:
        return {
            "check": "agent_identity",
            "passed": False,
            "reason": f"Agent '{agent_id}' presented WorkOrder belonging to '{work_order.agent_id}'.",
        }
    return {
        "check": "agent_identity",
        "passed": True,
        "reason": f"Agent '{agent_id}' identity and WorkOrder binding verified.",
    }


def check_tool_permission(agent_id: str, tool_name: str, work_order: WorkOrder) -> Dict[str, Any]:
    caps = SERVER_AGENT_CAPABILITIES.get(agent_id, {})
    is_write = tool_name in WriteTools.WRITE_TOOL_NAMES

    if is_write and caps.get("read_only", True):
        return {
            "check": "tool_permission",
            "passed": False,
            "reason": f"Read-only agent '{agent_id}' is strictly prohibited from executing write tool '{tool_name}'.",
        }
    if tool_name not in caps.get("allowed_tools", set()):
        return {
            "check": "tool_permission",
            "passed": False,
            "reason": f"Tool '{tool_name}' is not permitted in server-side RBAC profile for '{agent_id}'.",
        }
    if tool_name in work_order.forbidden_actions:
        return {
            "check": "tool_permission",
            "passed": False,
            "reason": f"Tool '{tool_name}' is explicitly listed in WorkOrder forbidden_actions.",
        }
    if tool_name not in work_order.allowed_tools:
        return {
            "check": "tool_permission",
            "passed": False,
            "reason": f"Tool '{tool_name}' is outside WorkOrder allowed_tools.",
        }
    return {
        "check": "tool_permission",
        "passed": True,
        "reason": f"Tool '{tool_name}' is authorized for '{agent_id}' under WorkOrder '{work_order.work_order_id}'.",
    }


def check_target_scope(target_id: str, work_order: WorkOrder) -> Dict[str, Any]:
    if not target_id:
        return {
            "check": "target_scope",
            "passed": False,
            "reason": "Missing target_id for scoped operation.",
        }
    if target_id not in work_order.allowed_target_scope:
        return {
            "check": "target_scope",
            "passed": False,
            "reason": (
                f"Target '{target_id}' is outside WorkOrder allowed_target_scope "
                f"{work_order.allowed_target_scope}."
            ),
        }
    return {
        "check": "target_scope",
        "passed": True,
        "reason": f"Target '{target_id}' is within assigned WorkOrder scope.",
    }


def check_supporting_evidence(
    tool_name: str,
    evidence_refs: List[str],
    investigation_id: str,
    db: DatabaseManager,
) -> Dict[str, Any]:
    if tool_name not in WriteTools.WRITE_TOOL_NAMES:
        return {
            "check": "supporting_evidence",
            "passed": True,
            "reason": "Read operation does not require prior write-action evidence.",
        }
    clean_refs = [r.strip() for r in evidence_refs if r and r.strip()]
    if not clean_refs:
        return {
            "check": "supporting_evidence",
            "passed": False,
            "reason": f"Sensitive write action '{tool_name}' blocked: no supporting evidence references provided.",
        }
    # Verify at least one evidence reference is grounded in investigation evidence or alerts/logs
    with db.connection() as conn:
        bundles = conn.execute(
            "SELECT bundle_json FROM evidence_bundles WHERE investigation_id = ?",
            (investigation_id,),
        ).fetchall()
        known_ids = set()
        for row in bundles:
            import json
            data = json.loads(row["bundle_json"])
            for ev in data.get("supporting_evidence", []):
                known_ids.add(ev.get("evidence_id"))
                if ev.get("source_ref"):
                    known_ids.add(ev.get("source_ref"))
        # Also allow verified synthetic log/alert IDs if passed directly in manual/API checks
        log_rows = conn.execute("SELECT log_id FROM sim_auth_logs").fetchall()
        alert_rows = conn.execute("SELECT alert_id FROM sim_security_alerts").fetchall()
        perm_rows = conn.execute("SELECT perm_id FROM sim_permissions").fetchall()
        for r in log_rows:
            known_ids.add(r["log_id"])
        for r in alert_rows:
            known_ids.add(r["alert_id"])
        for r in perm_rows:
            known_ids.add(r["perm_id"])

    verified = [ref for ref in clean_refs if ref in known_ids]
    if not verified:
        return {
            "check": "supporting_evidence",
            "passed": False,
            "reason": f"Provided evidence references {clean_refs} could not be verified against collected evidence.",
        }
    return {
        "check": "supporting_evidence",
        "passed": True,
        "reason": f"Verified supporting evidence references: {verified}.",
    }


def check_resource_budget(
    work_order: WorkOrder, tool_calls_used: int
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    deadline_dt = datetime.fromisoformat(work_order.deadline)
    if now > deadline_dt:
        return {
            "check": "resource_budget",
            "passed": False,
            "reason": f"WorkOrder '{work_order.work_order_id}' deadline ({work_order.deadline}) exceeded.",
        }
    if tool_calls_used >= work_order.max_tool_calls:
        return {
            "check": "resource_budget",
            "passed": False,
            "reason": (
                f"Agent '{work_order.agent_id}' reached tool-call budget "
                f"({tool_calls_used}/{work_order.max_tool_calls})."
            ),
        }
    return {
        "check": "resource_budget",
        "passed": True,
        "reason": f"Within budget ({tool_calls_used}/{work_order.max_tool_calls} tool calls used).",
    }


def check_action_history_idempotency(
    tool_name: str,
    investigation_id: str,
    target_id: str,
    idempotency_key: str,
    db: DatabaseManager,
) -> Dict[str, Any]:
    if tool_name not in WriteTools.WRITE_TOOL_NAMES:
        return {
            "check": "action_history_idempotency",
            "passed": True,
            "reason": "Idempotency lock applies only to state-changing write actions.",
        }
    with db.connection() as conn:
        existing_key = conn.execute(
            "SELECT * FROM action_idempotency WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if existing_key:
            return {
                "check": "action_history_idempotency",
                "passed": False,
                "reason": (
                    f"Duplicate write action blocked: idempotency key '{idempotency_key}' "
                    f"already recorded with status '{existing_key['status']}'."
                ),
            }
        existing_semantic = conn.execute(
            """
            SELECT idempotency_key, status FROM action_idempotency
            WHERE investigation_id = ? AND tool_name = ? AND target_id = ?
            AND status IN ('EXECUTED', 'PENDING_APPROVAL', 'ALLOWED')
            """,
            (investigation_id, tool_name, target_id),
        ).fetchone()
        if existing_semantic:
            return {
                "check": "action_history_idempotency",
                "passed": False,
                "reason": (
                    f"Duplicate write action blocked: '{tool_name}' on target '{target_id}' "
                    f"already executed or pending in investigation '{investigation_id}' "
                    f"(key={existing_semantic['idempotency_key']})."
                ),
            }
    return {
        "check": "action_history_idempotency",
        "passed": True,
        "reason": f"No prior duplicate action found for '{tool_name}' on '{target_id}'.",
    }


def evaluate_human_approval_requirement(
    tool_name: str, risk_level: RiskLevel
) -> Dict[str, Any]:
    if tool_name not in WriteTools.WRITE_TOOL_NAMES:
        return {
            "check": "risk_and_approval",
            "requires_human_approval": False,
            "reason": "Read-only tool does not require human approval.",
        }
    if risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        return {
            "check": "risk_and_approval",
            "requires_human_approval": True,
            "reason": (
                f"Write tool '{tool_name}' carries {risk_level.value} risk and requires "
                "explicit human SOC authorization before execution."
            ),
        }
    return {
        "check": "risk_and_approval",
        "requires_human_approval": False,
        "reason": f"Write tool '{tool_name}' carries {risk_level.value} risk; eligible for autonomous execution.",
    }
