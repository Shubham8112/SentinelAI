"""Runtime Firewall evaluation, execution, and event query APIs."""

from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_operator
from app.database.session import get_db
from app.models import SecurityEvent, User
from app.sandbox.executor import SandboxExecutor
from app.schemas.api_schemas import (
    FirewallActionRequest,
    FirewallActionResponse,
    SecurityEventResponse,
)
from app.services.firewall_orchestrator import FirewallOrchestrator

router = APIRouter(prefix="/api/firewall", tags=["Firewall"])


def _to_action_response(result: dict) -> FirewallActionResponse:
    evt = result["event"]
    risk = result["risk"]
    apr = result["approval_request"]
    return FirewallActionResponse(
        event_uid=evt.event_uid,
        action_type=evt.action_type,
        target_operation=evt.target_operation,
        decision=evt.decision,
        risk_score=evt.risk_score,
        risk_level=evt.risk_level,
        threat_category=evt.threat_category,
        explanation=evt.explanation,
        matched_policy_name=evt.matched_policy_name,
        execution_status=evt.execution_status,
        execution_output=evt.execution_output,
        execution_mode=evt.execution_mode,
        executed=result["executed"],
        approval_request_uid=apr.request_uid if apr else None,
        rule_score=risk.rule_score,
        ml_score=risk.ml_score,
        ml_label=risk.ml_label,
        ml_confidence=risk.ml_confidence,
        factors=risk.factors,
        timestamp=evt.timestamp,
    )


@router.post("/evaluate", response_model=FirewallActionResponse)
def evaluate_action(
    payload: FirewallActionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Evaluate a proposed AI agent action against firewall policies without executing it."""
    orch = FirewallOrchestrator()
    try:
        res = orch.process_action(
            db,
            action_type=payload.action_type,
            operation=payload.operation,
            arguments=payload.arguments,
            working_directory=payload.working_directory,
            requested_permissions=payload.requested_permissions,
            content=payload.content,
            method=payload.method,
            execute=False,
            session_id=payload.session_id,
            actor_username=current_user.username,
            live_network=False,
        )
        return _to_action_response(res)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/execute", response_model=FirewallActionResponse)
def execute_action(
    payload: FirewallActionRequest,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Evaluate an AI agent action and execute it in the sandbox only if allowed or validly approved."""
    orch = FirewallOrchestrator()
    try:
        res = orch.process_action(
            db,
            action_type=payload.action_type,
            operation=payload.operation,
            arguments=payload.arguments,
            working_directory=payload.working_directory,
            requested_permissions=payload.requested_permissions,
            content=payload.content,
            method=payload.method,
            execute=True,
            approval_uid=payload.approval_uid,
            session_id=payload.session_id,
            actor_username=current_user.username,
            live_network=payload.live_network,
        )
        return _to_action_response(res)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("/events", response_model=List[SecurityEventResponse])
def list_security_events(
    decision: Optional[str] = Query(default=None),
    action_type: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List intercepted firewall security events with optional filtering."""
    query = db.query(SecurityEvent)
    if decision:
        query = query.filter(SecurityEvent.decision == decision.upper())
    if action_type:
        query = query.filter(SecurityEvent.action_type == action_type)
    if risk_level:
        query = query.filter(SecurityEvent.risk_level == risk_level.lower())
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            (SecurityEvent.target_operation.ilike(like))
            | (SecurityEvent.threat_category.ilike(like))
            | (SecurityEvent.explanation.ilike(like))
        )
    return query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc()).limit(limit).all()


@router.get("/sandbox-status")
def get_sandbox_status(current_user: User = Depends(get_current_user)):
    """Report current Docker sandbox availability or simulation mode status."""
    st = SandboxExecutor().get_status()
    return {
        "docker_available": st.docker_available,
        "mode": st.mode,
        "image": st.image,
        "message": st.message,
    }
