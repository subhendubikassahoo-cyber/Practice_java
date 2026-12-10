"""Deterministic risk scoring engine for requested cybersecurity actions."""

from __future__ import annotations

from typing import Optional

from database.db import DatabaseManager
from database.models import RiskLevel


class RiskEngine:
    """Computes action risk level from tool criticality and target sensitivity."""

    BASE_TOOL_RISK = {
        "read_auth_logs": RiskLevel.LOW,
        "read_user_info": RiskLevel.LOW,
        "read_access_permissions": RiskLevel.LOW,
        "read_device_status": RiskLevel.LOW,
        "read_security_alerts": RiskLevel.LOW,
        "revoke_sessions": RiskLevel.MEDIUM,
        "isolate_device": RiskLevel.HIGH,
        "disable_account": RiskLevel.HIGH,
        "enable_account": RiskLevel.HIGH,
    }

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def assess_risk(
        self, tool_name: str, target_type: str, target_id: str
    ) -> RiskLevel:
        """Assess risk level independently of any LLM."""
        base = self.BASE_TOOL_RISK.get(tool_name, RiskLevel.HIGH)
        if base == RiskLevel.LOW:
            return RiskLevel.LOW

        if target_type == "account" and target_id:
            with self.db.connection() as conn:
                row = conn.execute(
                    "SELECT privilege_level, role FROM sim_users WHERE user_id = ?",
                    (target_id,),
                ).fetchone()
            if row:
                priv = row["privilege_level"]
                if priv in ("ADMIN", "EXECUTIVE"):
                    return RiskLevel.CRITICAL
                if priv == "ELEVATED" and tool_name in ("disable_account", "enable_account"):
                    return RiskLevel.HIGH
                if tool_name == "revoke_sessions" and priv == "STANDARD":
                    return RiskLevel.MEDIUM

        if target_type == "device" and target_id:
            with self.db.connection() as conn:
                row = conn.execute(
                    "SELECT owner_user_id FROM sim_devices WHERE device_id = ?",
                    (target_id,),
                ).fetchone()
            if row:
                with self.db.connection() as conn:
                    u = conn.execute(
                        "SELECT privilege_level FROM sim_users WHERE user_id = ?",
                        (row["owner_user_id"],),
                    ).fetchone()
                if u and u["privilege_level"] in ("ADMIN", "EXECUTIVE"):
                    return RiskLevel.CRITICAL

        return base
