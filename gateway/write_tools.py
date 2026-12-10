"""Simulated write tools — only executed via ToolGateway after Gate ALLOW / Human Approval.

All operations strictly mutate synthetic SIMULATED SQLite tables and are labeled SIMULATED.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict

from database.db import DatabaseManager


class WriteTools:
    """Simulated containment and remediation write actions."""

    WRITE_TOOL_NAMES = frozenset(
        {
            "disable_account",
            "enable_account",
            "revoke_sessions",
            "isolate_device",
        }
    )

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def disable_account(self, user_id: str, reason: str = "") -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT user_id, username, status FROM sim_users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                return {"simulated": True, "success": False, "error": f"User {user_id} not found"}
            conn.execute(
                "UPDATE sim_users SET status = 'DISABLED_SIMULATED' WHERE user_id = ?",
                (user_id,),
            )
        return {
            "simulated": True,
            "success": True,
            "action": "disable_account",
            "user_id": user_id,
            "username": row["username"],
            "previous_status": row["status"],
            "new_status": "DISABLED_SIMULATED",
            "reason": reason,
            "label": "SIMULATED ACCOUNT CONTAINMENT",
        }

    def enable_account(self, user_id: str, reason: str = "") -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT user_id, username, status FROM sim_users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                return {"simulated": True, "success": False, "error": f"User {user_id} not found"}
            conn.execute(
                "UPDATE sim_users SET status = 'ACTIVE' WHERE user_id = ?",
                (user_id,),
            )
        return {
            "simulated": True,
            "success": True,
            "action": "enable_account",
            "user_id": user_id,
            "username": row["username"],
            "previous_status": row["status"],
            "new_status": "ACTIVE",
            "reason": reason,
            "label": "SIMULATED ACCOUNT RESTORATION",
        }

    def revoke_sessions(self, user_id: str, reason: str = "") -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT user_id, username FROM sim_users WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                return {"simulated": True, "success": False, "error": f"User {user_id} not found"}
            conn.execute(
                "UPDATE sim_users SET sessions_revoked_at = ? WHERE user_id = ?",
                (now, user_id),
            )
        return {
            "simulated": True,
            "success": True,
            "action": "revoke_sessions",
            "user_id": user_id,
            "username": row["username"],
            "sessions_revoked_at": now,
            "reason": reason,
            "label": "SIMULATED SESSION REVOCATION",
        }

    def isolate_device(self, device_id: str, reason: str = "") -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT device_id, hostname, status FROM sim_devices WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if row is None:
                return {"simulated": True, "success": False, "error": f"Device {device_id} not found"}
            conn.execute(
                "UPDATE sim_devices SET status = 'ISOLATED_SIMULATED', isolated = 1 WHERE device_id = ?",
                (device_id,),
            )
        return {
            "simulated": True,
            "success": True,
            "action": "isolate_device",
            "device_id": device_id,
            "hostname": row["hostname"],
            "previous_status": row["status"],
            "new_status": "ISOLATED_SIMULATED",
            "reason": reason,
            "label": "SIMULATED ENDPOINT ISOLATION",
        }
