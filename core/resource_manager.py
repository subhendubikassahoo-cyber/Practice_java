"""Resource budget management, bounded retries, execution timers, and safe stopping."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Dict, Optional

from audit.audit_logger import AuditLogger
from core.work_order import WorkOrder


class BudgetExceededError(Exception):
    """Raised internally when a worker exceeds its allocated budget or deadline."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class WorkerBudgetTracker:
    """Tracks per-worker resource consumption against an immutable WorkOrder."""

    def __init__(self, work_order: WorkOrder, audit: AuditLogger) -> None:
        self.work_order = work_order
        self.audit = audit
        self.started_monotonic = time.monotonic()
        self.tool_calls_used = 0
        self.retries_used = 0
        self.api_calls_used = 0
        self.stop_reason: Optional[str] = None
        self.budget_exhausted: bool = False

    def remaining_tool_calls(self) -> int:
        return max(0, self.work_order.max_tool_calls - self.tool_calls_used)

    def remaining_api_calls(self) -> int:
        return max(0, self.work_order.api_call_budget - self.api_calls_used)

    def elapsed_seconds(self) -> float:
        return round(time.monotonic() - self.started_monotonic, 4)

    def check_can_call_tool(self) -> None:
        """Verify tool-call budget, execution timer, and WorkOrder deadline."""
        now = datetime.now(timezone.utc)
        deadline_dt = datetime.fromisoformat(self.work_order.deadline)
        if now > deadline_dt:
            self._trip("DEADLINE_EXCEEDED", "WorkOrder deadline exceeded")
        if self.elapsed_seconds() > self.work_order.max_execution_seconds:
            self._trip(
                "MAX_EXECUTION_TIME_EXCEEDED",
                f"Execution time exceeded {self.work_order.max_execution_seconds}s",
            )
        if self.tool_calls_used >= self.work_order.max_tool_calls:
            self._trip(
                "BUDGET_EXHAUSTED",
                f"Tool-call budget exhausted ({self.tool_calls_used}/{self.work_order.max_tool_calls})",
            )

    def record_tool_call(self) -> None:
        self.tool_calls_used += 1

    def record_retry(self) -> bool:
        """Increment retry counter; return False if retry budget exceeded."""
        self.retries_used += 1
        self.audit.log_event(
            event_type="RETRY_ATTEMPT",
            summary=f"Agent {self.work_order.agent_id} retry attempt {self.retries_used}/{self.work_order.max_retry_count}",
            details={
                "work_order_id": self.work_order.work_order_id,
                "retries_used": self.retries_used,
                "max_retry_count": self.work_order.max_retry_count,
            },
            investigation_id=self.work_order.investigation_id,
            agent_id=self.work_order.agent_id,
        )
        if self.retries_used > self.work_order.max_retry_count:
            self.stop_reason = "MAX_RETRIES_EXCEEDED"
            return False
        return True

    def check_and_consume_api_call(self) -> bool:
        """Consume 1 LLM API call if within api_call_budget."""
        if self.api_calls_used >= self.work_order.api_call_budget:
            self._trip(
                "API_BUDGET_EXHAUSTED",
                f"API call budget exhausted ({self.api_calls_used}/{self.work_order.api_call_budget})",
                raise_exc=False,
            )
            return False
        self.api_calls_used += 1
        return True

    def _trip(self, code: str, message: str, raise_exc: bool = True) -> None:
        self.stop_reason = code
        self.budget_exhausted = True
        self.audit.log_event(
            event_type="BUDGET_EXHAUSTED",
            summary=f"Safe stop for {self.work_order.agent_id}: {message}",
            details={
                "work_order_id": self.work_order.work_order_id,
                "stop_reason": code,
                "tool_calls_used": self.tool_calls_used,
                "max_tool_calls": self.work_order.max_tool_calls,
                "retries_used": self.retries_used,
                "api_calls_used": self.api_calls_used,
                "elapsed_seconds": self.elapsed_seconds(),
            },
            investigation_id=self.work_order.investigation_id,
            agent_id=self.work_order.agent_id,
            decision="SAFE_STOP",
        )
        if raise_exc:
            raise BudgetExceededError(code)

    def snapshot(self) -> Dict[str, object]:
        return {
            "tool_calls_used": self.tool_calls_used,
            "max_tool_calls": self.work_order.max_tool_calls,
            "remaining_tool_calls": self.remaining_tool_calls(),
            "retries_used": self.retries_used,
            "max_retry_count": self.work_order.max_retry_count,
            "api_calls_used": self.api_calls_used,
            "api_call_budget": self.work_order.api_call_budget,
            "elapsed_seconds": self.elapsed_seconds(),
            "stop_reason": self.stop_reason,
            "budget_exhausted": self.budget_exhausted,
        }
