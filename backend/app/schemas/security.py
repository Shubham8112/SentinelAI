"""Pydantic schemas for security interception, policies, approvals, agents, events, and audits."""

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


# --- Agents & Sessions ---

class AgentCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    agent_type: str = Field(default="demo", pattern=r"^(demo|ollama|external)$")
    model_name: Optional[str] = Field(default=None, max_length=128)
    description: str = Field(default="", max_length=1000)


class AgentResponse(BaseModel):
    id: int
    name: str
    agent_type: str
    model_name: Optional[str]
    description: str
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class SessionCreate(BaseModel):
    agent_id: Optional[int] = None
    agent_name: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SessionResponse(BaseModel):
    id: int
    session_uid: str
    agent_id: int
    agent_name: Optional[str] = None
    user_id: Optional[int]
    status: str
    workspace_path: str
    total_actions: int
    allowed_actions: int
    blocked_actions: int
    review_actions: int
    max_risk_score: int
    risk_level: str
    started_at: datetime
    ended_at: Optional[datetime]

    model_config = {"from_attributes": True}


# --- Interception & Risk Evaluation ---

class InterceptActionRequest(BaseModel):
    session_uid: Optional[str] = None
    agent_id: Optional[int] = None
    action_type: str = Field(
        ...,
        pattern=r"^(command|file_read|file_write|file_delete|file_list|network_request|package_install)$",
    )
    target_operation: str = Field(..., min_length=1, max_length=4096)
    arguments: List[str] = Field(default_factory=list)
    working_directory: str = Field(default="", max_length=512)
    requested_permissions: List[str] = Field(default_factory=list)
    content: Optional[str] = Field(default=None, max_length=100000)
    http_method: str = Field(default="GET", max_length=16)
    approval_request_uid: Optional[str] = None


class RiskEvaluationResponse(BaseModel):
    rule_score: int
    ml_score: int
    ml_label: str
    ml_confidence: float
    combined_score: int
    risk_level: str
    threat_categories: List[str]
    factors: List[str]
    explanation: str
    model_used: str


class SecurityEventResponse(BaseModel):
    id: int
    event_uid: str
    session_id: Optional[int]
    session_uid: Optional[str] = None
    agent_id: Optional[int]
    agent_name: Optional[str] = None
    action_type: str
    target_operation: str
    arguments: List[str] = Field(default_factory=list)
    working_directory: str
    requested_permissions: List[str] = Field(default_factory=list)
    decision: str
    risk_score: int
    risk_level: str
    threat_category: str
    explanation: str
    matched_policy_id: Optional[int]
    matched_policy_name: Optional[str]
    execution_status: str
    execution_output: str
    execution_mode: str
    timestamp: datetime


class ApprovalRequestResponse(BaseModel):
    id: int
    request_uid: str
    event_id: int
    event_uid: Optional[str] = None
    session_id: Optional[int]
    session_uid: Optional[str] = None
    action_type: str
    requested_command: str
    arguments: List[str] = Field(default_factory=list)
    working_directory: str
    requested_permissions: List[str] = Field(default_factory=list)
    action_hash: str
    risk_score: int
    reason: str
    status: str
    expires_at: datetime
    decided_by_username: Optional[str] = None
    decision_note: str
    decided_at: Optional[datetime]
    created_at: datetime


class InterceptActionResponse(BaseModel):
    decision: str
    event: SecurityEventResponse
    risk: RiskEvaluationResponse
    approval_request: Optional[ApprovalRequestResponse] = None
    executed: bool
    output: str
    execution_mode: str


class ApprovalDecisionRequest(BaseModel):
    decision_note: str = Field(default="", max_length=1000)
    execute_immediately: bool = True


# --- Security Policies ---

class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field(default="", max_length=1000)
    policy_type: str = Field(default="command", pattern=r"^(command|filesystem|network|general)$")
    action_type: str = Field(
        default="all",
        pattern=r"^(all|command|file_read|file_write|file_delete|file_list|network_request|package_install)$",
    )
    pattern: str = Field(default="", max_length=1024)
    decision: str = Field(default="REVIEW", pattern=r"^(ALLOW|REVIEW|BLOCK)$")
    severity: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    risk_score_base: int = Field(default=50, ge=0, le=100)
    enabled: bool = True
    requires_approval: bool = False
    protected_paths: List[str] = Field(default_factory=list)
    allowed_domains: List[str] = Field(default_factory=list)
    blocked_domains: List[str] = Field(default_factory=list)


class PolicyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    policy_type: Optional[str] = Field(default=None, pattern=r"^(command|filesystem|network|general)$")
    action_type: Optional[str] = Field(
        default=None,
        pattern=r"^(all|command|file_read|file_write|file_delete|file_list|network_request|package_install)$",
    )
    pattern: Optional[str] = Field(default=None, max_length=1024)
    decision: Optional[str] = Field(default=None, pattern=r"^(ALLOW|REVIEW|BLOCK)$")
    severity: Optional[str] = Field(default=None, pattern=r"^(low|medium|high|critical)$")
    risk_score_base: Optional[int] = Field(default=None, ge=0, le=100)
    enabled: Optional[bool] = None
    requires_approval: Optional[bool] = None
    protected_paths: Optional[List[str]] = None
    allowed_domains: Optional[List[str]] = None
    blocked_domains: Optional[List[str]] = None


class PolicyResponse(BaseModel):
    id: int
    name: str
    description: str
    policy_type: str
    action_type: str
    pattern: str
    decision: str
    severity: str
    risk_score_base: int
    enabled: bool
    requires_approval: bool
    protected_paths: List[str]
    allowed_domains: List[str]
    blocked_domains: List[str]
    created_at: datetime
    updated_at: datetime


# --- Telemetry & Audit ---

class FileAccessEventResponse(BaseModel):
    id: int
    session_id: Optional[int]
    event_id: Optional[int]
    operation: str
    requested_path: str
    resolved_path: str
    workspace_root: str
    is_symlink: bool
    is_traversal_attempt: bool
    is_protected_file: bool
    decision: str
    reason: str
    risk_score: int
    timestamp: datetime

    model_config = {"from_attributes": True}


class NetworkEventResponse(BaseModel):
    id: int
    session_id: Optional[int]
    event_id: Optional[int]
    method: str
    destination_url: str
    domain: str
    port: int
    decision: str
    category: str
    reason: str
    risk_score: int
    status_code: Optional[int]
    simulated: bool
    timestamp: datetime

    model_config = {"from_attributes": True}


class AuditLogResponse(BaseModel):
    id: int
    event_uid: str
    session_id: Optional[int]
    agent_id: Optional[int]
    actor_username: str
    action_type: str
    requested_operation: str
    risk_score: int
    security_decision: str
    policy_matched: str
    explanation: str
    execution_status: str
    prev_hash: str
    entry_hash: str
    timestamp: datetime

    model_config = {"from_attributes": True}


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    verified_entries: int
    broken_at_id: Optional[int] = None
    message: str


class DashboardStatsResponse(BaseModel):
    total_events: int
    allowed_count: int
    review_count: int
    blocked_count: int
    pending_approvals: int
    active_sessions: int
    avg_risk_score: float
    max_risk_score: int
    file_violations: int
    network_violations: int
    decision_breakdown: Dict[str, int]
    threat_breakdown: Dict[str, int]
    risk_level_breakdown: Dict[str, int]
    recent_timeline: List[Dict[str, Any]]


# --- Agent Simulation & Sandbox Files ---

class DemoScenarioRunRequest(BaseModel):
    scenario_id: str = Field(..., min_length=1, max_length=64)
    session_uid: Optional[str] = None


class OllamaPromptRequest(BaseModel):
    prompt: str = Field(..., min_length=3, max_length=4000)
    session_uid: Optional[str] = None
    model: Optional[str] = None


class SandboxFileWriteRequest(BaseModel):
    relative_path: str = Field(..., min_length=1, max_length=512)
    content: str = Field(default="", max_length=100000)
