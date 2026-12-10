"""Formal immutable WorkOrder specification and server-side signed registry."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from config import get_settings
from database.db import DatabaseManager


class WorkOrder(BaseModel):
    """Formal, immutable WorkOrder issued exclusively by Supervisor / Server.

    Frozen model + HMAC-SHA256 signature prevents agents from altering
    their permissions, scopes, or budgets.
    """

    model_config = ConfigDict(frozen=True)

    work_order_id: str
    agent_id: str
    investigation_id: str
    goal: str
    allowed_tools: List[str] = Field(default_factory=list)
    forbidden_actions: List[str] = Field(default_factory=list)
    allowed_target_scope: List[str] = Field(default_factory=list)
    max_tool_calls: int = Field(ge=1, le=50)
    max_retry_count: int = Field(ge=0, le=10)
    required_evidence: List[str] = Field(default_factory=list)
    stop_conditions: List[str] = Field(default_factory=list)
    deadline: str
    max_execution_seconds: float = Field(default=30.0, ge=1.0)
    api_call_budget: int = Field(default=8, ge=1)
    signature: str = ""


def _compute_signature(payload: Dict, secret: str) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class WorkOrderRegistry:
    """Server-side WorkOrder issuer and integrity verifier."""

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db
        self.secret = get_settings().work_order_signing_secret

    def create_work_order(
        self,
        agent_id: str,
        investigation_id: str,
        goal: str,
        allowed_tools: List[str],
        forbidden_actions: List[str],
        allowed_target_scope: List[str],
        max_tool_calls: int = 8,
        max_retry_count: int = 2,
        required_evidence: Optional[List[str]] = None,
        stop_conditions: Optional[List[str]] = None,
        deadline_seconds: int = 120,
        max_execution_seconds: float = 30.0,
        api_call_budget: int = 8,
    ) -> WorkOrder:
        """Issue, sign, and persist a new formal WorkOrder."""
        now = datetime.now(timezone.utc)
        work_order_id = f"WO-{uuid.uuid4().hex[:10].upper()}"
        deadline = (now + timedelta(seconds=deadline_seconds)).isoformat()

        unsigned_payload = {
            "work_order_id": work_order_id,
            "agent_id": agent_id,
            "investigation_id": investigation_id,
            "goal": goal,
            "allowed_tools": list(allowed_tools),
            "forbidden_actions": list(forbidden_actions),
            "allowed_target_scope": list(allowed_target_scope),
            "max_tool_calls": max_tool_calls,
            "max_retry_count": max_retry_count,
            "required_evidence": list(required_evidence or []),
            "stop_conditions": list(
                stop_conditions
                or [
                    "budget_exhausted",
                    "deadline_exceeded",
                    "sufficient_evidence_collected",
                    "unrecoverable_tool_error",
                ]
            ),
            "deadline": deadline,
            "max_execution_seconds": max_execution_seconds,
            "api_call_budget": api_call_budget,
        }
        signature = _compute_signature(unsigned_payload, self.secret)
        work_order = WorkOrder(**unsigned_payload, signature=signature)

        with self.db.connection() as conn:
            conn.execute(
                """
                INSERT INTO work_orders
                (work_order_id, investigation_id, agent_id, goal, payload_json, signature, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    work_order.work_order_id,
                    work_order.investigation_id,
                    work_order.agent_id,
                    work_order.goal,
                    json.dumps(unsigned_payload, sort_keys=True),
                    signature,
                    now.isoformat(),
                ),
            )
        return work_order

    def get_work_order(self, work_order_id: str) -> Optional[WorkOrder]:
        """Fetch and verify a WorkOrder from server-side storage."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT payload_json, signature FROM work_orders WHERE work_order_id = ?",
                (work_order_id,),
            ).fetchone()
        if row is None:
            return None
        payload = json.loads(row["payload_json"])
        expected_sig = _compute_signature(payload, self.secret)
        if not hmac.compare_digest(expected_sig, row["signature"]):
            raise ValueError(f"WorkOrder {work_order_id} failed server-side HMAC integrity check")
        return WorkOrder(**payload, signature=row["signature"])

    def verify_work_order(self, work_order: WorkOrder) -> bool:
        """Verify that a presented WorkOrder matches the server-side signed record."""
        stored = self.get_work_order(work_order.work_order_id)
        if stored is None:
            return False
        return (
            hmac.compare_digest(stored.signature, work_order.signature)
            and stored.model_dump() == work_order.model_dump()
        )
