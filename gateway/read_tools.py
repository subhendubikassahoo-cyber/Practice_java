"""Read-only simulated cybersecurity inspection tools."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from database.db import DatabaseManager


class ReadTools:
    """Simulated read tools backed by SQLite synthetic tables."""

    READ_TOOL_NAMES = frozenset(
        {
            "read_auth_logs",
            "read_user_info",
            "read_access_permissions",
            "read_device_status",
            "read_security_alerts",
        }
    )

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def read_auth_logs(
        self,
        user_id: Optional[str] = None,
        device_id: Optional[str] = None,
        limit: int = 50,
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []
        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if device_id:
            clauses.append("device_id = ?")
            params.append(device_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM sim_auth_logs {where} ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self.db.connection() as conn:
            rows = [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]
        return {"simulated": True, "count": len(rows), "logs": rows}

    def read_user_info(self, user_id: str) -> Dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM sim_users WHERE user_id = ? OR username = ?",
                (user_id, user_id),
            ).fetchone()
        if row is None:
            return {"simulated": True, "found": False, "user": None}
        return {"simulated": True, "found": True, "user": dict(row)}

    def read_access_permissions(self, user_id: str) -> Dict[str, Any]:
        with self.db.connection() as conn:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM sim_permissions WHERE user_id = ? ORDER BY granted_at DESC",
                    (user_id,),
                ).fetchall()
            ]
        return {"simulated": True, "user_id": user_id, "count": len(rows), "permissions": rows}

    def read_device_status(
        self, device_id: Optional[str] = None, owner_user_id: Optional[str] = None
    ) -> Dict[str, Any]:
        with self.db.connection() as conn:
            if device_id:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM sim_devices WHERE device_id = ?", (device_id,)
                    ).fetchall()
                ]
            elif owner_user_id:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM sim_devices WHERE owner_user_id = ?", (owner_user_id,)
                    ).fetchall()
                ]
            else:
                rows = [dict(r) for r in conn.execute("SELECT * FROM sim_devices").fetchall()]
        return {"simulated": True, "count": len(rows), "devices": rows}

    def read_security_alerts(
        self, target_id: Optional[str] = None, severity: Optional[str] = None
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []
        if target_id:
            clauses.append("target_id = ?")
            params.append(target_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM sim_security_alerts {where} ORDER BY timestamp DESC"
        with self.db.connection() as conn:
            rows = [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]
        return {"simulated": True, "count": len(rows), "alerts": rows}
