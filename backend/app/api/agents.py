"""Agent registry, session lifecycle management, and built-in demo scenario APIs."""

import json
import uuid
from datetime import datetime, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_operator
from app.core.config import settings
from app.database.session import get_db
from app.models import Agent, AgentSession, SecurityEvent, User
from app.schemas.api_schemas import (
    AgentResponse,
    SecurityEventResponse,
    SessionCreateRequest,
    SessionResponse,
)
from app.security.audit_service import record_audit_event
from app.services.agent_adapter import run_demo_scenario

router = APIRouter(prefix="/api/agents", tags=["Agents & Sessions"])


def _serialize_session(s: AgentSession) -> SessionResponse:
    return SessionResponse(
        id=s.id,
        session_uid=s.session_uid,
        agent_id=s.agent_id,
        agent_name=s.agent.name if s.agent else "Unknown Agent",
        user_id=s.user_id,
        status=s.status,
        workspace_path=s.workspace_path,
        total_actions=s.total_actions,
        allowed_actions=s.allowed_actions,
        blocked_actions=s.blocked_actions,
        review_actions=s.review_actions,
        max_risk_score=s.max_risk_score,
        risk_level=s.risk_level,
        started_at=s.started_at,
        ended_at=s.ended_at,
    )


@router.get("", response_model=List[AgentResponse])
def list_agents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List available AI coding agent adapters."""
    return db.query(Agent).order_by(Agent.id.asc()).all()


@router.post("/sessions", response_model=SessionResponse, status_code=status.HTTP_201_CREATED)
def create_session(
    payload: SessionCreateRequest = SessionCreateRequest(),
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Start a new monitored AI agent session confined to the configured workspace."""
    agent = None
    if payload.agent_id:
        agent = db.query(Agent).filter(Agent.id == payload.agent_id).first()
    elif payload.agent_name:
        agent = db.query(Agent).filter(Agent.name == payload.agent_name).first()
    else:
        agent = db.query(Agent).order_by(Agent.id.asc()).first()

    if not agent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent not found")

    ws_path = str(settings.workspace_path)
    session_obj = AgentSession(
        session_uid=f"sess-{uuid.uuid4().hex[:12]}",
        agent_id=agent.id,
        user_id=current_user.id,
        status="active",
        workspace_path=ws_path,
        metadata_json=json.dumps(payload.metadata),
    )
    db.add(session_obj)
    db.flush()

    record_audit_event(
        db,
        session_id=session_obj.id,
        agent_id=agent.id,
        actor_username=current_user.username,
        action_type="session_start",
        requested_operation=f"Start agent session '{session_obj.session_uid}' for {agent.name}",
        risk_score=5,
        security_decision="ALLOW",
        policy_matched="session-lifecycle",
        explanation=f"Session confined to workspace {ws_path}",
        execution_status="active",
    )
    db.commit()
    db.refresh(session_obj)
    return _serialize_session(session_obj)


@router.get("/sessions", response_model=List[SessionResponse])
def list_sessions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List all agent sessions."""
    sessions = db.query(AgentSession).order_by(AgentSession.started_at.desc(), AgentSession.id.desc()).all()
    return [_serialize_session(s) for s in sessions]


@router.get("/sessions/{session_id}", response_model=SessionResponse)
def get_session(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get details of a single agent session."""
    s = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    return _serialize_session(s)


@router.get("/sessions/{session_id}/events", response_model=List[SecurityEventResponse])
def get_session_events(
    session_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Get action history for a specific agent session."""
    s = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    return (
        db.query(SecurityEvent)
        .filter(SecurityEvent.session_id == session_id)
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .all()
    )


@router.post("/sessions/{session_id}/pause", response_model=SessionResponse)
def pause_session(
    session_id: int,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Pause an active agent session."""
    s = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if s.status == "terminated":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot pause a terminated session")
    s.status = "paused"
    db.commit()
    db.refresh(s)
    return _serialize_session(s)


@router.post("/sessions/{session_id}/resume", response_model=SessionResponse)
def resume_session(
    session_id: int,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Resume a paused agent session."""
    s = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if s.status != "paused":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only paused sessions can be resumed")
    s.status = "active"
    db.commit()
    db.refresh(s)
    return _serialize_session(s)


@router.post("/sessions/{session_id}/stop", response_model=SessionResponse)
def stop_session(
    session_id: int,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Terminate an agent session immediately."""
    s = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    s.status = "terminated"
    s.ended_at = datetime.now(timezone.utc)
    record_audit_event(
        db,
        session_id=s.id,
        agent_id=s.agent_id,
        actor_username=current_user.username,
        action_type="session_stop",
        requested_operation=f"Terminate agent session '{s.session_uid}'",
        risk_score=10,
        security_decision="ALLOW",
        policy_matched="session-lifecycle",
        explanation=f"Session terminated by {current_user.username}",
        execution_status="terminated",
    )
    db.commit()
    db.refresh(s)
    return _serialize_session(s)


@router.post("/sessions/{session_id}/demo")
def trigger_demo_scenario(
    session_id: int,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Run the built-in Student Management App security demo scenario inside this session."""
    s = db.query(AgentSession).filter(AgentSession.id == session_id).first()
    if not s:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    if s.status != "active":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Session must be active to run demo (current: '{s.status}')",
        )
    return run_demo_scenario(
        db,
        session_id=s.id,
        agent_id=s.agent_id,
        actor_username=current_user.username,
    )
