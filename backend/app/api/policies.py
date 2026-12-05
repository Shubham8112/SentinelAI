"""Security Policy management CRUD APIs with mandatory audit logging."""

import json
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_operator
from app.database.session import get_db
from app.models import SecurityPolicy, User
from app.schemas.api_schemas import PolicyCreate, PolicyResponse, PolicyUpdate
from app.security.audit_service import record_audit_event

router = APIRouter(prefix="/api/policies", tags=["Security Policies"])


@router.get("", response_model=List[PolicyResponse])
def list_policies(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List all configured firewall security policies."""
    return db.query(SecurityPolicy).order_by(SecurityPolicy.id.asc()).all()


@router.post("", response_model=PolicyResponse, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreate,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Create a new security policy and log the change in the audit chain."""
    existing = db.query(SecurityPolicy).filter(SecurityPolicy.name == payload.name).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A policy with that name already exists")

    policy = SecurityPolicy(
        name=payload.name.strip(),
        description=payload.description.strip(),
        policy_type=payload.policy_type,
        action_type=payload.action_type,
        pattern=payload.pattern.strip(),
        decision=payload.decision,
        severity=payload.severity,
        risk_score_base=payload.risk_score_base,
        enabled=payload.enabled,
        requires_approval=payload.requires_approval or (payload.decision == "REVIEW"),
        protected_paths_json=json.dumps(payload.protected_paths),
        allowed_domains_json=json.dumps(payload.allowed_domains),
        blocked_domains_json=json.dumps(payload.blocked_domains),
        created_by_id=current_user.id,
    )
    db.add(policy)
    db.flush()

    record_audit_event(
        db,
        actor_username=current_user.username,
        action_type="policy_create",
        requested_operation=f"Create policy '{policy.name}' ({policy.decision})",
        risk_score=policy.risk_score_base,
        security_decision="ALLOW",
        policy_matched=policy.name,
        explanation=f"Policy created by {current_user.username}: pattern='{policy.pattern}'",
        execution_status="applied",
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.put("/{policy_id}", response_model=PolicyResponse)
def update_policy(
    policy_id: int,
    payload: PolicyUpdate,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Update an existing security policy and log the modification."""
    policy = db.query(SecurityPolicy).filter(SecurityPolicy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    if payload.name is not None and payload.name != policy.name:
        dup = db.query(SecurityPolicy).filter(SecurityPolicy.name == payload.name, SecurityPolicy.id != policy_id).first()
        if dup:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Policy name already exists")
        policy.name = payload.name.strip()

    for attr in (
        "description",
        "policy_type",
        "action_type",
        "pattern",
        "decision",
        "severity",
        "risk_score_base",
        "enabled",
        "requires_approval",
    ):
        val = getattr(payload, attr)
        if val is not None:
            setattr(policy, attr, val.strip() if isinstance(val, str) else val)

    if payload.protected_paths is not None:
        policy.protected_paths_json = json.dumps(payload.protected_paths)
    if payload.allowed_domains is not None:
        policy.allowed_domains_json = json.dumps(payload.allowed_domains)
    if payload.blocked_domains is not None:
        policy.blocked_domains_json = json.dumps(payload.blocked_domains)

    record_audit_event(
        db,
        actor_username=current_user.username,
        action_type="policy_update",
        requested_operation=f"Update policy #{policy.id} '{policy.name}' (enabled={policy.enabled}, decision={policy.decision})",
        risk_score=policy.risk_score_base,
        security_decision="ALLOW",
        policy_matched=policy.name,
        explanation=f"Policy updated by {current_user.username}",
        execution_status="applied",
    )
    db.commit()
    db.refresh(policy)
    return policy


@router.delete("/{policy_id}")
def delete_policy(
    policy_id: int,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Delete a security policy and record the change in the audit log."""
    policy = db.query(SecurityPolicy).filter(SecurityPolicy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    policy_name = policy.name
    db.delete(policy)
    record_audit_event(
        db,
        actor_username=current_user.username,
        action_type="policy_delete",
        requested_operation=f"Delete policy #{policy_id} '{policy_name}'",
        risk_score=40,
        security_decision="ALLOW",
        policy_matched=policy_name,
        explanation=f"Policy deleted by {current_user.username}",
        execution_status="applied",
    )
    db.commit()
    return {"message": f"Policy '{policy_name}' deleted"}
