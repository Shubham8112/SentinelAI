"""Pydantic request and response schemas for SentinelAI APIs."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


ActionType = Literal[
    "command",
    "package_install",
    "file_read",
    "file_write",
    "file_create",
    "file_modify",
    "file_delete",
    "file_list",
    "network_request",
]


class FirewallActionRequest(BaseModel):
    action_type: ActionType = "command"
    operation: str = Field(..., min_length=1, max_length=2000)
    arguments: List[str] = Field(default_factory=list)
    working_directory: str = Field(default="", max_length=512)
    requested_permissions: List[str] = Field(default_factory=list)
    content: Optional[str] = None
    method: str = Field(default="GET", max_length=16)
    session_id: Optional[int] = None
    approval_uid: Optional[str] = None
    live_network: bool = False


class FirewallActionResponse(BaseModel):
    event_uid: str
    action_type: str
    target_operation: str
    decision: str
    risk_score: int
    risk_level: str
    threat_category: str
    explanation: str
    matched_policy_name: Optional[str]
    execution_status: str
    execution_output: str
    execution_mode: str
    executed: bool
    approval_request_uid: Optional[str] = None
    rule_score: int
    ml_score: Optional[int]
    ml_label: Optional[str]
    ml_confidence: Optional[float]
    factors: List[str] = Field(default_factory=list)
    timestamp: datetime


class SecurityEventResponse(BaseModel):
    id: int
    event_uid: str
    session_id: Optional[int]
    agent_id: Optional[int]
    action_type: str
    target_operation: str
    arguments_json: str
    working_directory: str
    requested_permissions_json: str
    decision: str
    risk_score: int
    risk_level: str
    threat_category: str
    explanation: str
    matched_policy_name: Optional[str]
    execution_status: str
    execution_output: str
    execution_mode: str
    timestamp: datetime

    model_config = {"from_attributes": True}


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=3, max_length=128)
    description: str = Field(default="", max_length=1000)
    policy_type: Literal["command", "filesystem", "network", "general"] = "command"
    action_type: str = Field(default="all", max_length=64)
    pattern: str = Field(default="", max_length=1000)
    decision: Literal["ALLOW", "REVIEW", "BLOCK"] = "REVIEW"
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    risk_score_base: int = Field(default=50, ge=0, le=100)
    enabled: bool = True
    requires_approval: bool = False
    protected_paths: List[str] = Field(default_factory=list)
    allowed_domains: List[str] = Field(default_factory=list)
    blocked_domains: List[str] = Field(default_factory=list)


class PolicyUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=3, max_length=128)
    description: Optional[str] = Field(default=None, max_length=1000)
    policy_type: Optional[Literal["command", "filesystem", "network", "general"]] = None
    action_type: Optional[str] = Field(default=None, max_length=64)
    pattern: Optional[str] = Field(default=None, max_length=1000)
    decision: Optional[Literal["ALLOW", "REVIEW", "BLOCK"]] = None
    severity: Optional[Literal["low", "medium", "high", "critical"]] = None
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
    protected_paths_json: str
    allowed_domains_json: str
    blocked_domains_json: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AgentResponse(BaseModel):
    id: int
    name: str
    agent_type: str
    model_name: Optional[str]
    description: str
    status: str
    created_at: datetime

    model_config = {"from_attributes": True}


class SessionCreateRequest(BaseModel):
    agent_id: Optional[int] = None
    agent_name: Optional[str] = None
    workspace_path: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SessionResponse(BaseModel):
    id: int
    session_uid: str
    agent_id: int
    agent_name: str = ""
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


class ApprovalDecisionRequest(BaseModel):
    note: str = Field(default="", max_length=500)


class ApprovalResponse(BaseModel):
    id: int
    request_uid: str
    event_id: int
    session_id: Optional[int]
    action_type: str
    requested_command: str
    arguments_json: str
    working_directory: str
    requested_permissions_json: str
    action_hash: str
    risk_score: int
    reason: str
    status: str
    expires_at: datetime
    decided_by_id: Optional[int]
    decision_note: str
    decided_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


class AIAnalyzeRequest(BaseModel):
    action_type: ActionType = "command"
    operation: str = Field(..., min_length=1, max_length=2000)
    arguments: List[str] = Field(default_factory=list)
    use_ollama: bool = False
