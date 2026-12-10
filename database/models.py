"""Pydantic data models for API requests, responses, and database records."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class InvestigationStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    CONFLICTING_FINDINGS = "CONFLICTING_FINDINGS"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    FAILED = "FAILED"


class PolicyDecisionType(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class CreateInvestigationRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=2000)
    target_user_id: Optional[str] = Field(default=None, max_length=64)
    target_device_id: Optional[str] = Field(default=None, max_length=64)
    scenario_id: Optional[str] = Field(default=None, max_length=64)


class ToolExecuteRequest(BaseModel):
    work_order_id: str = Field(..., min_length=3)
    agent_id: str = Field(..., min_length=3)
    tool_name: str = Field(..., min_length=2)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    evidence_refs: List[str] = Field(default_factory=list)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)


class PolicyEvaluateRequest(BaseModel):
    work_order_id: str = Field(..., min_length=3)
    agent_id: str = Field(..., min_length=3)
    tool_name: str = Field(..., min_length=2)
    target_type: str = Field(default="account")
    target_id: str = Field(..., min_length=1)
    evidence_refs: List[str] = Field(default_factory=list)
    idempotency_key: Optional[str] = Field(default=None, max_length=128)
    arguments: Dict[str, Any] = Field(default_factory=dict)


class ApprovalDecisionRequest(BaseModel):
    reviewer: str = Field(default="soc_analyst_lead", min_length=2, max_length=100)
    notes: str = Field(default="", max_length=1000)


class ScenarioRunRequest(BaseModel):
    reset_state: bool = Field(default=False)
