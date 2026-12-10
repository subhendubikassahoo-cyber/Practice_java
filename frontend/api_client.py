"""Unified client connecting Streamlit to FastAPI or embedded GovernanceOrchestrator.

If the FastAPI backend is reachable at API_BASE_URL, requests are sent over HTTP.
If no external FastAPI server is running (e.g. single-process Streamlit Cloud or
Hugging Face Spaces drag-and-drop deployment), it seamlessly uses an embedded
in-process GovernanceOrchestrator with the exact same governance, gate, and audit logic.
"""

from __future__ import annotations

import os
from typing import Any, Dict, Optional

import requests
import streamlit as st

from config import get_settings
from core.orchestrator import GovernanceOrchestrator
from database.models import (
    ApprovalDecisionRequest,
    CreateInvestigationRequest,
    PolicyEvaluateRequest,
)
from database.seed_data import seed_simulated_data
from scenarios.registry import list_scenarios, run_scenario


@st.cache_resource
def _get_embedded_orchestrator() -> GovernanceOrchestrator:
    return GovernanceOrchestrator()


class APIClient:
    """Client with automatic HTTP -> embedded orchestrator fallback for 1-click deploy."""

    def __init__(self, base_url: Optional[str] = None) -> None:
        settings = get_settings()
        secret_url = None
        secret_key = None
        try:
            secret_url = st.secrets.get("API_BASE_URL")
            secret_key = st.secrets.get("API_AUTH_KEY")
        except Exception:
            pass
        resolved_url = base_url or os.environ.get("API_BASE_URL") or secret_url or settings.api_base_url
        self.base_url = resolved_url.rstrip("/")
        self.headers: Dict[str, str] = {"Content-Type": "application/json"}
        api_key = (os.environ.get("API_AUTH_KEY") or secret_key or settings.api_auth_key).strip()
        if api_key:
            self.headers["X-API-Key"] = api_key
        self._mode = self._detect_mode()

    def _detect_mode(self) -> str:
        try:
            r = requests.get(f"{self.base_url}/health", headers=self.headers, timeout=1.5)
            if r.ok:
                return "http"
        except Exception:
            pass
        return "embedded"

    @property
    def is_embedded(self) -> bool:
        return self._mode == "embedded"

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}{path}"
        resp = requests.request(method, url, headers=self.headers, timeout=25, **kwargs)
        if not resp.ok:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise RuntimeError(f"API {resp.status_code} ({path}): {detail}")
        return resp.json()

    def health(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/health")
        settings = get_settings()
        return {
            "status": "ok",
            "mode": "embedded",
            "demo_mode": settings.demo_mode,
            "llm_enabled": settings.llm_enabled,
            "simulated_environment": True,
        }

    def dashboard_metrics(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/dashboard/metrics")
        return _get_embedded_orchestrator().get_dashboard_metrics()

    def simulated_entities(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/simulated/entities")
        orch = _get_embedded_orchestrator()
        with orch.db.connection() as conn:
            users = [dict(r) for r in conn.execute("SELECT * FROM sim_users ORDER BY user_id").fetchall()]
            devices = [dict(r) for r in conn.execute("SELECT * FROM sim_devices ORDER BY device_id").fetchall()]
            alerts = [dict(r) for r in conn.execute("SELECT * FROM sim_security_alerts ORDER BY timestamp DESC").fetchall()]
        return {"simulated": True, "users": users, "devices": devices, "alerts": alerts}

    def reset_simulated_entities(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("POST", "/simulated/reset")
        orch = _get_embedded_orchestrator()
        seed_simulated_data(orch.db, force_reset_sim_data=True)
        orch.audit.log_event(
            event_type="SIMULATED_DATA_RESET",
            summary="Reset SIMULATED target users, devices, and logs to baseline.",
            details={"simulated": True},
            agent_id="supervisor_agent",
        )
        return {"status": "reset_complete", "simulated": True}

    def list_investigations(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/investigations")
        items = _get_embedded_orchestrator().list_investigations()
        return {"count": len(items), "investigations": items}

    def create_investigation(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("POST", "/investigations", json=payload)
        req = CreateInvestigationRequest(**payload)
        return _get_embedded_orchestrator().create_investigation(
            title=req.title,
            description=req.description,
            target_user_id=req.target_user_id,
            target_device_id=req.target_device_id,
            scenario_id=req.scenario_id,
        )

    def get_investigation(self, investigation_id: str) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", f"/investigations/{investigation_id}")
        orch = _get_embedded_orchestrator()
        return {
            "investigation": orch.get_investigation(investigation_id),
            "evidence_bundles": orch.get_evidence(investigation_id),
            "policy_decisions": orch.list_policy_decisions(investigation_id),
        }

    def run_investigation(self, investigation_id: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("POST", f"/investigations/{investigation_id}/run", json=payload or {})
        p = payload or {}
        return _get_embedded_orchestrator().run_investigation(
            investigation_id=investigation_id,
            worker_overrides=p.get("worker_overrides"),
            agent_options=p.get("agent_options"),
        )

    def list_agents(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/agents")
        agents = _get_embedded_orchestrator().list_agents()
        return {"count": len(agents), "agents": agents}

    def list_policy_decisions(self, investigation_id: Optional[str] = None) -> Dict[str, Any]:
        if self._mode == "http":
            params = {"investigation_id": investigation_id} if investigation_id else None
            return self._request("GET", "/policy/decisions", params=params)
        decisions = _get_embedded_orchestrator().list_policy_decisions(investigation_id=investigation_id)
        return {"count": len(decisions), "decisions": decisions}

    def evaluate_policy(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("POST", "/policy/evaluate", json=payload)
        req = PolicyEvaluateRequest(**payload)
        orch = _get_embedded_orchestrator()
        wo = orch.work_orders.get_work_order(req.work_order_id)
        if wo is None:
            raise RuntimeError(f"WorkOrder '{req.work_order_id}' not found.")
        return orch.gate.evaluate(
            work_order=wo,
            agent_id=req.agent_id,
            tool_name=req.tool_name,
            target_type=req.target_type,
            target_id=req.target_id,
            evidence_refs=req.evidence_refs,
            idempotency_key=req.idempotency_key,
            arguments=req.arguments,
            persist_decision=True,
        ).model_dump()

    def get_evidence(self, investigation_id: str) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", f"/evidence/{investigation_id}")
        bundles = _get_embedded_orchestrator().get_evidence(investigation_id)
        return {"investigation_id": investigation_id, "count": len(bundles), "bundles": bundles}

    def list_approvals(self, status: Optional[str] = None) -> Dict[str, Any]:
        if self._mode == "http":
            params = {"status": status} if status else None
            return self._request("GET", "/approvals", params=params)
        items = _get_embedded_orchestrator().list_approvals(status=status)
        return {"count": len(items), "approvals": items}

    def approve_request(self, approval_id: str, reviewer: str, notes: str) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request(
                "POST",
                f"/approvals/{approval_id}/approve",
                json={"reviewer": reviewer, "notes": notes},
            )
        req = ApprovalDecisionRequest(reviewer=reviewer, notes=notes)
        return _get_embedded_orchestrator().gateway.approve_and_execute(
            approval_id=approval_id, reviewer=req.reviewer, notes=req.notes
        )

    def reject_request(self, approval_id: str, reviewer: str, notes: str) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request(
                "POST",
                f"/approvals/{approval_id}/reject",
                json={"reviewer": reviewer, "notes": notes},
            )
        req = ApprovalDecisionRequest(reviewer=reviewer, notes=notes)
        return _get_embedded_orchestrator().gateway.reject_approval(
            approval_id=approval_id, reviewer=req.reviewer, notes=req.notes
        )

    def query_audit(self, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        clean = {k: v for k, v in (params or {}).items() if v}
        if self._mode == "http":
            return self._request("GET", "/audit", params=clean)
        events = _get_embedded_orchestrator().audit.query_events(**clean)
        return {"count": len(events), "events": events}

    def verify_audit(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/audit/verify")
        return _get_embedded_orchestrator().audit.verify_integrity()

    def diagnose_audit(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/audit/diagnose")
        from audit.recovery import diagnose_audit_chain

        return diagnose_audit_chain(_get_embedded_orchestrator().db)

    def list_scenarios(self) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request("GET", "/scenarios")
        scenarios = list_scenarios()
        return {"count": len(scenarios), "scenarios": scenarios}

    def run_scenario(self, scenario_id: str, reset_state: bool = False) -> Dict[str, Any]:
        if self._mode == "http":
            return self._request(
                "POST",
                f"/scenarios/{scenario_id}/run",
                json={"reset_state": reset_state},
            )
        orch = _get_embedded_orchestrator()
        if reset_state:
            seed_simulated_data(orch.db, force_reset_sim_data=True)
        return run_scenario(scenario_id, orch)
