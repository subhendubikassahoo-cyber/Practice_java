"""FastAPI backend for the Governed Multi-Agent Cybersecurity Investigation System."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from config import get_settings
from core.orchestrator import GovernanceOrchestrator
from database.models import (
    ApprovalDecisionRequest,
    CreateInvestigationRequest,
    PolicyEvaluateRequest,
    ScenarioRunRequest,
    ToolExecuteRequest,
)
from database.seed_data import seed_simulated_data
from scenarios.registry import list_scenarios, run_scenario

settings = get_settings()
orchestrator = GovernanceOrchestrator()

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description=(
        "Governed Multi-Agent AI Cybersecurity Investigation Prototype with "
        "Context-Aware Action Control Gate, WorkOrders, Tool Gateway, and Append-Only Audit Log."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8501", "http://localhost:8501"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def verify_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    """Enforce X-API-Key header server-side when API_AUTH_KEY is configured."""
    expected = get_settings().api_auth_key.strip()
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")


@app.get("/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "demo_mode": settings.demo_mode,
        "llm_enabled": settings.llm_enabled,
        "simulated_environment": True,
    }


@app.get("/dashboard/metrics", dependencies=[Depends(verify_api_key)])
def dashboard_metrics() -> Dict[str, Any]:
    return orchestrator.get_dashboard_metrics()


@app.get("/simulated/entities", dependencies=[Depends(verify_api_key)])
def list_simulated_entities() -> Dict[str, Any]:
    with orchestrator.db.connection() as conn:
        users = [dict(r) for r in conn.execute("SELECT * FROM sim_users ORDER BY user_id").fetchall()]
        devices = [dict(r) for r in conn.execute("SELECT * FROM sim_devices ORDER BY device_id").fetchall()]
        alerts = [dict(r) for r in conn.execute("SELECT * FROM sim_security_alerts ORDER BY timestamp DESC").fetchall()]
    return {"simulated": True, "users": users, "devices": devices, "alerts": alerts}


@app.post("/simulated/reset", dependencies=[Depends(verify_api_key)])
def reset_simulated_entities() -> Dict[str, Any]:
    """Reset simulated users/devices/alerts to baseline while keeping append-only audit log intact."""
    seed_simulated_data(orchestrator.db, force_reset_sim_data=True)
    orchestrator.audit.log_event(
        event_type="SIMULATED_DATA_RESET",
        summary="Reset SIMULATED target users, devices, and logs to baseline.",
        details={"simulated": True},
        agent_id="supervisor_agent",
    )
    return {"status": "reset_complete", "simulated": True}


@app.post("/investigations", dependencies=[Depends(verify_api_key)])
def create_investigation(req: CreateInvestigationRequest) -> Dict[str, Any]:
    return orchestrator.create_investigation(
        title=req.title,
        description=req.description,
        target_user_id=req.target_user_id,
        target_device_id=req.target_device_id,
        scenario_id=req.scenario_id,
    )


@app.get("/investigations", dependencies=[Depends(verify_api_key)])
def get_investigations() -> Dict[str, Any]:
    items = orchestrator.list_investigations()
    return {"count": len(items), "investigations": items}


@app.get("/investigations/{investigation_id}", dependencies=[Depends(verify_api_key)])
def get_investigation(investigation_id: str) -> Dict[str, Any]:
    try:
        inv = orchestrator.get_investigation(investigation_id)
        bundles = orchestrator.get_evidence(investigation_id)
        decisions = orchestrator.list_policy_decisions(investigation_id)
        return {
            "investigation": inv,
            "evidence_bundles": bundles,
            "policy_decisions": decisions,
        }
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/investigations/{investigation_id}/run", dependencies=[Depends(verify_api_key)])
def run_investigation(
    investigation_id: str,
    body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    try:
        payload = body or {}
        return orchestrator.run_investigation(
            investigation_id=investigation_id,
            worker_overrides=payload.get("worker_overrides"),
            agent_options=payload.get("agent_options"),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/agents", dependencies=[Depends(verify_api_key)])
def get_agents() -> Dict[str, Any]:
    agents = orchestrator.list_agents()
    return {"count": len(agents), "agents": agents}


@app.get("/agents/{agent_id}", dependencies=[Depends(verify_api_key)])
def get_agent(agent_id: str) -> Dict[str, Any]:
    try:
        return orchestrator.get_agent(agent_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/tools/execute", dependencies=[Depends(verify_api_key)])
def execute_tool(req: ToolExecuteRequest) -> Dict[str, Any]:
    wo = orchestrator.work_orders.get_work_order(req.work_order_id)
    if wo is None:
        raise HTTPException(status_code=404, detail=f"WorkOrder '{req.work_order_id}' not found.")
    return orchestrator.gateway.execute_tool(
        work_order=wo,
        agent_id=req.agent_id,
        tool_name=req.tool_name,
        arguments=req.arguments,
        evidence_refs=req.evidence_refs,
        idempotency_key=req.idempotency_key,
    )


@app.post("/policy/evaluate", dependencies=[Depends(verify_api_key)])
def evaluate_policy(req: PolicyEvaluateRequest) -> Dict[str, Any]:
    wo = orchestrator.work_orders.get_work_order(req.work_order_id)
    if wo is None:
        raise HTTPException(status_code=404, detail=f"WorkOrder '{req.work_order_id}' not found.")
    res = orchestrator.gate.evaluate(
        work_order=wo,
        agent_id=req.agent_id,
        tool_name=req.tool_name,
        target_type=req.target_type,
        target_id=req.target_id,
        evidence_refs=req.evidence_refs,
        idempotency_key=req.idempotency_key,
        arguments=req.arguments,
        persist_decision=True,
    )
    return res.model_dump()


@app.get("/policy/decisions", dependencies=[Depends(verify_api_key)])
def get_policy_decisions(investigation_id: Optional[str] = None) -> Dict[str, Any]:
    decisions = orchestrator.list_policy_decisions(investigation_id=investigation_id)
    return {"count": len(decisions), "decisions": decisions}


@app.get("/evidence/{investigation_id}", dependencies=[Depends(verify_api_key)])
def get_evidence(investigation_id: str) -> Dict[str, Any]:
    bundles = orchestrator.get_evidence(investigation_id)
    return {"investigation_id": investigation_id, "count": len(bundles), "bundles": bundles}


@app.get("/approvals", dependencies=[Depends(verify_api_key)])
def get_approvals(status: Optional[str] = None) -> Dict[str, Any]:
    items = orchestrator.list_approvals(status=status)
    return {"count": len(items), "approvals": items}


@app.post("/approvals/{approval_id}/approve", dependencies=[Depends(verify_api_key)])
def approve_request(approval_id: str, req: ApprovalDecisionRequest) -> Dict[str, Any]:
    try:
        return orchestrator.gateway.approve_and_execute(
            approval_id=approval_id,
            reviewer=req.reviewer,
            notes=req.notes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/approvals/{approval_id}/reject", dependencies=[Depends(verify_api_key)])
def reject_request(approval_id: str, req: ApprovalDecisionRequest) -> Dict[str, Any]:
    try:
        return orchestrator.gateway.reject_approval(
            approval_id=approval_id,
            reviewer=req.reviewer,
            notes=req.notes,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/audit", dependencies=[Depends(verify_api_key)])
def get_audit_log(
    event_type: Optional[str] = None,
    investigation_id: Optional[str] = None,
    agent_id: Optional[str] = None,
    decision: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=200, ge=1, le=1000),
) -> Dict[str, Any]:
    events = orchestrator.audit.query_events(
        event_type=event_type,
        investigation_id=investigation_id,
        agent_id=agent_id,
        decision=decision,
        search=search,
        limit=limit,
    )
    return {"count": len(events), "events": events}


@app.get("/audit/verify", dependencies=[Depends(verify_api_key)])
def verify_audit_log() -> Dict[str, Any]:
    return orchestrator.audit.verify_integrity()


@app.get("/audit/diagnose", dependencies=[Depends(verify_api_key)])
def diagnose_audit_log() -> Dict[str, Any]:
    from audit.recovery import diagnose_audit_chain

    return diagnose_audit_chain(orchestrator.db)


@app.get("/scenarios", dependencies=[Depends(verify_api_key)])
def get_scenarios() -> Dict[str, Any]:
    scenarios = list_scenarios()
    return {"count": len(scenarios), "scenarios": scenarios}


@app.post("/scenarios/{scenario_id}/run", dependencies=[Depends(verify_api_key)])
def execute_scenario(
    scenario_id: str, req: Optional[ScenarioRunRequest] = None
) -> Dict[str, Any]:
    if req and req.reset_state:
        seed_simulated_data(orchestrator.db, force_reset_sim_data=True)
    try:
        return run_scenario(scenario_id, orchestrator)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
