"""Human-in-the-loop approval management APIs."""

import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_operator
from app.database.session import get_db
from app.models import ApprovalRequest, User
from app.schemas.api_schemas import ApprovalDecisionRequest, ApprovalResponse
from app.security.audit_service import record_audit_event
from app.services.approval_service import decide_approval, expire_stale_approvals
from app.services.firewall_orchestrator import FirewallOrchestrator
from app.services.ws_manager import broadcaster

router = APIRouter(prefix="/api/approvals", tags=["Approvals"])


def _find_approval(db: Session, identifier: str) -> Optional[ApprovalRequest]:
    if identifier.isdigit():
        found = db.query(ApprovalRequest).filter(ApprovalRequest.id == int(identifier)).first()
        if found:
            return found
    return db.query(ApprovalRequest).filter(ApprovalRequest.request_uid == identifier).first()


@router.get("", response_model=List[ApprovalResponse])
def list_approvals(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List pending and historical human approval requests."""
    expire_stale_approvals(db)
    db.commit()

    query = db.query(ApprovalRequest)
    if status_filter:
        query = query.filter(ApprovalRequest.status == status_filter.lower())
    return query.order_by(ApprovalRequest.created_at.desc(), ApprovalRequest.id.desc()).limit(limit).all()


@router.post("/{approval_id}/approve", response_model=ApprovalResponse)
def approve_request(
    approval_id: str,
    payload: ApprovalDecisionRequest = ApprovalDecisionRequest(),
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Approve a pending action request bound strictly to its action hash."""
    req = _find_approval(db, approval_id)
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")

    ok, msg, updated = decide_approval(
        db,
        request_uid=req.request_uid,
        approve=True,
        user=current_user,
        note=payload.note,
    )
    if not ok or not updated:
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)

    record_audit_event(
        db,
        session_id=updated.session_id,
        actor_username=current_user.username,
        action_type="approval_decision",
        requested_operation=f"APPROVE {updated.request_uid}: {updated.requested_command}",
        risk_score=updated.risk_score,
        security_decision="ALLOW",
        policy_matched="human-approval-workflow",
        explanation=updated.decision_note,
        execution_status="approved",
    )
    db.commit()
    db.refresh(updated)
    broadcaster.broadcast_sync("approval_updated", {"request_uid": updated.request_uid, "status": updated.status})
    return updated


@router.post("/{approval_id}/reject", response_model=ApprovalResponse)
def reject_request(
    approval_id: str,
    payload: ApprovalDecisionRequest = ApprovalDecisionRequest(),
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Reject a pending action request."""
    req = _find_approval(db, approval_id)
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")

    ok, msg, updated = decide_approval(
        db,
        request_uid=req.request_uid,
        approve=False,
        user=current_user,
        note=payload.note,
    )
    if not ok or not updated:
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)

    record_audit_event(
        db,
        session_id=updated.session_id,
        actor_username=current_user.username,
        action_type="approval_decision",
        requested_operation=f"REJECT {updated.request_uid}: {updated.requested_command}",
        risk_score=updated.risk_score,
        security_decision="BLOCK",
        policy_matched="human-approval-workflow",
        explanation=updated.decision_note,
        execution_status="rejected",
    )
    db.commit()
    db.refresh(updated)
    broadcaster.broadcast_sync("approval_updated", {"request_uid": updated.request_uid, "status": updated.status})
    return updated


@router.post("/{approval_id}/expire", response_model=ApprovalResponse)
def expire_request(
    approval_id: str,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Manually expire a pending approval request so it can no longer be executed."""
    from datetime import datetime, timezone

    req = _find_approval(db, approval_id)
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    if req.status != "pending":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Request already '{req.status}'")

    now = datetime.now(timezone.utc)
    req.status = "expired"
    req.decided_by_id = current_user.id
    req.decided_at = now
    req.decision_note = f"Manually expired by {current_user.username}"
    if req.event:
        req.event.execution_status = "expired"

    record_audit_event(
        db,
        session_id=req.session_id,
        actor_username=current_user.username,
        action_type="approval_decision",
        requested_operation=f"EXPIRE {req.request_uid}: {req.requested_command}",
        risk_score=req.risk_score,
        security_decision="BLOCK",
        policy_matched="human-approval-workflow",
        explanation=req.decision_note,
        execution_status="expired",
    )
    db.commit()
    db.refresh(req)
    return req


@router.post("/{approval_id}/execute")
def execute_approved_request(
    approval_id: str,
    current_user: User = Depends(require_operator),
    db: Session = Depends(get_db),
):
    """Execute an approved request using its bound action hash."""
    req = _find_approval(db, approval_id)
    if not req:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found")
    if req.status != "approved":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Approval must be in 'approved' state to execute (current: '{req.status}')",
        )

    args = json.loads(req.arguments_json or "[]")
    perms = json.loads(req.requested_permissions_json or "[]")
    orch = FirewallOrchestrator()
    res = orch.process_action(
        db,
        action_type=req.action_type,
        operation=req.requested_command,
        arguments=args,
        working_directory=req.working_directory,
        requested_permissions=perms,
        execute=True,
        approval_uid=req.request_uid,
        session_id=req.session_id,
        actor_username=current_user.username,
    )
    evt = res["event"]
    return {
        "event_uid": evt.event_uid,
        "executed": res["executed"],
        "execution_status": evt.execution_status,
        "execution_output": evt.execution_output,
        "execution_mode": evt.execution_mode,
    }
