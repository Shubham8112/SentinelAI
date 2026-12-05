"""SQLAlchemy ORM models for SentinelAI."""

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(128), nullable=False, default="")
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="analyst")  # admin | analyst | viewer
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    sessions = relationship("AgentSession", back_populates="user")
    policies = relationship("SecurityPolicy", back_populates="created_by")
    approvals_decided = relationship("ApprovalRequest", back_populates="decided_by")


class Agent(Base):
    __tablename__ = "agents"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), unique=True, nullable=False, index=True)
    agent_type = Column(String(32), nullable=False, default="demo")  # demo | ollama | external
    model_name = Column(String(128), nullable=True)
    description = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="active")  # active | disabled
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    sessions = relationship("AgentSession", back_populates="agent")
    events = relationship("SecurityEvent", back_populates="agent")


class AgentSession(Base):
    __tablename__ = "agent_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_uid = Column(String(64), unique=True, nullable=False, index=True)
    agent_id = Column(Integer, ForeignKey("agents.id", ondelete="RESTRICT"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status = Column(String(32), nullable=False, default="active", index=True)  # active | paused | terminated | completed
    workspace_path = Column(String(512), nullable=False)
    total_actions = Column(Integer, nullable=False, default=0)
    allowed_actions = Column(Integer, nullable=False, default=0)
    blocked_actions = Column(Integer, nullable=False, default=0)
    review_actions = Column(Integer, nullable=False, default=0)
    max_risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(32), nullable=False, default="low")  # low | medium | high | critical
    started_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    metadata_json = Column(Text, nullable=False, default="{}")

    agent = relationship("Agent", back_populates="sessions")
    user = relationship("User", back_populates="sessions")
    events = relationship("SecurityEvent", back_populates="session")
    approvals = relationship("ApprovalRequest", back_populates="session")
    file_events = relationship("FileAccessEvent", back_populates="session")
    network_events = relationship("NetworkEvent", back_populates="session")


class SecurityPolicy(Base):
    __tablename__ = "security_policies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=False, default="")
    policy_type = Column(String(32), nullable=False, default="command", index=True)  # command | filesystem | network | general
    action_type = Column(String(64), nullable=False, default="all")  # command | file_read | file_write | file_delete | network_request | package_install | all
    pattern = Column(Text, nullable=False, default="")
    decision = Column(String(16), nullable=False, default="REVIEW")  # ALLOW | REVIEW | BLOCK
    severity = Column(String(16), nullable=False, default="medium")  # low | medium | high | critical
    risk_score_base = Column(Integer, nullable=False, default=50)
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    requires_approval = Column(Boolean, nullable=False, default=False)
    protected_paths_json = Column(Text, nullable=False, default="[]")
    allowed_domains_json = Column(Text, nullable=False, default="[]")
    blocked_domains_json = Column(Text, nullable=False, default="[]")
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    created_by = relationship("User", back_populates="policies")
    events = relationship("SecurityEvent", back_populates="matched_policy")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String(64), unique=True, nullable=False, index=True)
    session_id = Column(Integer, ForeignKey("agent_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    agent_id = Column(Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True, index=True)
    action_type = Column(String(64), nullable=False, index=True)
    target_operation = Column(Text, nullable=False)
    arguments_json = Column(Text, nullable=False, default="[]")
    working_directory = Column(String(512), nullable=False, default="")
    requested_permissions_json = Column(Text, nullable=False, default="[]")
    decision = Column(String(16), nullable=False, index=True)  # ALLOW | REVIEW | BLOCK
    risk_score = Column(Integer, nullable=False, default=0, index=True)
    risk_level = Column(String(32), nullable=False, default="low", index=True)
    threat_category = Column(String(64), nullable=False, default="none", index=True)
    explanation = Column(Text, nullable=False, default="")
    matched_policy_id = Column(Integer, ForeignKey("security_policies.id", ondelete="SET NULL"), nullable=True)
    matched_policy_name = Column(String(128), nullable=True)
    execution_status = Column(String(32), nullable=False, default="pending", index=True)
    execution_output = Column(Text, nullable=False, default="")
    execution_mode = Column(String(32), nullable=False, default="none")  # docker | simulation | controlled_fs | controlled_net | blocked | none
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    session = relationship("AgentSession", back_populates="events")
    agent = relationship("Agent", back_populates="events")
    matched_policy = relationship("SecurityPolicy", back_populates="events")
    approval_requests = relationship("ApprovalRequest", back_populates="event")
    risk_assessments = relationship("RiskAssessment", back_populates="event")

    __table_args__ = (
        Index("ix_security_events_decision_ts", "decision", "timestamp"),
    )


class ApprovalRequest(Base):
    __tablename__ = "approval_requests"

    id = Column(Integer, primary_key=True, index=True)
    request_uid = Column(String(64), unique=True, nullable=False, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id = Column(Integer, ForeignKey("agent_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    action_type = Column(String(64), nullable=False)
    requested_command = Column(Text, nullable=False)
    arguments_json = Column(Text, nullable=False, default="[]")
    working_directory = Column(String(512), nullable=False, default="")
    requested_permissions_json = Column(Text, nullable=False, default="[]")
    action_hash = Column(String(64), nullable=False, index=True)
    risk_score = Column(Integer, nullable=False, default=50)
    reason = Column(Text, nullable=False)
    status = Column(String(16), nullable=False, default="pending", index=True)  # pending | approved | rejected | expired | consumed
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    decided_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    decision_note = Column(Text, nullable=False, default="")
    decided_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    event = relationship("SecurityEvent", back_populates="approval_requests")
    session = relationship("AgentSession", back_populates="approvals")
    decided_by = relationship("User", back_populates="approvals_decided")


class FileAccessEvent(Base):
    __tablename__ = "file_access_events"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("agent_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True, index=True)
    operation = Column(String(32), nullable=False, index=True)  # read | write | create | modify | delete | list
    requested_path = Column(String(1024), nullable=False)
    resolved_path = Column(String(1024), nullable=False, default="")
    workspace_root = Column(String(512), nullable=False)
    is_symlink = Column(Boolean, nullable=False, default=False)
    is_traversal_attempt = Column(Boolean, nullable=False, default=False)
    is_protected_file = Column(Boolean, nullable=False, default=False)
    decision = Column(String(16), nullable=False, index=True)  # ALLOW | REVIEW | BLOCK
    reason = Column(Text, nullable=False, default="")
    risk_score = Column(Integer, nullable=False, default=0)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    session = relationship("AgentSession", back_populates="file_events")


class NetworkEvent(Base):
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("agent_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True, index=True)
    method = Column(String(16), nullable=False, default="GET")
    destination_url = Column(String(1024), nullable=False)
    domain = Column(String(255), nullable=False, index=True)
    port = Column(Integer, nullable=False, default=443)
    decision = Column(String(16), nullable=False, index=True)  # ALLOW | REVIEW | BLOCK
    category = Column(String(32), nullable=False, default="unknown")  # allowlisted | blocklisted | unknown | local
    reason = Column(Text, nullable=False, default="")
    risk_score = Column(Integer, nullable=False, default=0)
    status_code = Column(Integer, nullable=True)
    simulated = Column(Boolean, nullable=False, default=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    session = relationship("AgentSession", back_populates="network_events")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String(64), unique=True, nullable=False, index=True)
    session_id = Column(Integer, nullable=True, index=True)
    agent_id = Column(Integer, nullable=True, index=True)
    actor_username = Column(String(64), nullable=False, default="system")
    action_type = Column(String(64), nullable=False, index=True)
    requested_operation = Column(Text, nullable=False)
    risk_score = Column(Integer, nullable=False, default=0, index=True)
    security_decision = Column(String(16), nullable=False, index=True)
    policy_matched = Column(String(128), nullable=False, default="default")
    explanation = Column(Text, nullable=False, default="")
    execution_status = Column(String(32), nullable=False, default="recorded")
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id", ondelete="SET NULL"), nullable=True, index=True)
    session_id = Column(Integer, ForeignKey("agent_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    action_type = Column(String(64), nullable=False)
    operation_text = Column(Text, nullable=False)
    rule_score = Column(Integer, nullable=False, default=0)
    ml_score = Column(Integer, nullable=True)
    ml_label = Column(String(32), nullable=True)
    ml_confidence = Column(Float, nullable=True)
    combined_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(32), nullable=False, default="low")
    threat_categories_json = Column(Text, nullable=False, default="[]")
    factors_json = Column(Text, nullable=False, default="[]")
    explanation = Column(Text, nullable=False, default="")
    model_used = Column(String(64), nullable=False, default="hybrid-rules-v1")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    event = relationship("SecurityEvent", back_populates="risk_assessments")
