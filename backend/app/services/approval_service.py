"""Action-bound human approval workflow service."""

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy.orm import Session

from app.models import ApprovalRequest, SecurityEvent, User


DEFAULT_APPROVAL_TTL_MINUTES = 15


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_action_hash(
    *,
    action_type: str,
    requested_command: str,
    arguments: List[str],
    working_directory: str,
    requested_permissions: List[str],
) -> str:
    """
    Compute a SHA-256 fingerprint binding the approval strictly to the exact
    action type, command/target, arguments, working directory, and permissions.
    """
    payload = {
        "action_type": action_type,
        "requested_command": requested_command,
        "arguments": arguments,
        "working_directory": working_directory,
        "requested_permissions": sorted(set(requested_permissions)),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def expire_stale_approvals(db: Session) -> int:
    """Mark any pending approvals past their expiration timestamp as expired."""
    now = datetime.now(timezone.utc)
    pending = db.query(ApprovalRequest).filter(ApprovalRequest.status == "pending").all()
    count = 0
    for req in pending:
        if _ensure_utc(req.expires_at) <= now:
            req.status = "expired"
            req.decision_note = req.decision_note or "Approval window expired automatically."
            req.decided_at = now
            if req.event and req.event.execution_status == "pending_approval":
                req.event.execution_status = "expired"
            count += 1
    if count > 0:
        db.flush()
    return count


def create_approval_request(
    db: Session,
    *,
    event: SecurityEvent,
    action_type: str,
    requested_command: str,
    arguments: List[str],
    working_directory: str,
    requested_permissions: List[str],
    risk_score: int,
    reason: str,
    ttl_minutes: int = DEFAULT_APPROVAL_TTL_MINUTES,
) -> ApprovalRequest:
    """Create a pending human approval request bound to the exact action hash."""
    now = datetime.now(timezone.utc)
    action_hash = compute_action_hash(
        action_type=action_type,
        requested_command=requested_command,
        arguments=arguments,
        working_directory=working_directory,
        requested_permissions=requested_permissions,
    )
    req = ApprovalRequest(
        request_uid=f"apr-{uuid.uuid4().hex[:14]}",
        event_id=event.id,
        session_id=event.session_id,
        action_type=action_type,
        requested_command=requested_command,
        arguments_json=json.dumps(arguments),
        working_directory=working_directory,
        requested_permissions_json=json.dumps(sorted(set(requested_permissions))),
        action_hash=action_hash,
        risk_score=risk_score,
        reason=reason,
        status="pending",
        expires_at=now + timedelta(minutes=ttl_minutes),
        created_at=now,
    )
    db.add(req)
    db.flush()
    return req


def verify_and_consume_approval(
    db: Session,
    *,
    request_uid: str,
    action_type: str,
    requested_command: str,
    arguments: List[str],
    working_directory: str,
    requested_permissions: List[str],
) -> Tuple[bool, str, Optional[ApprovalRequest]]:
    """
    Validate that an approval exists, is approved, has not expired, and matches
    the exact requested action hash. Consumes the approval upon match.
    """
    expire_stale_approvals(db)
    req = db.query(ApprovalRequest).filter(ApprovalRequest.request_uid == request_uid).first()
    if not req:
        return False, f"Approval request '{request_uid}' not found.", None

    if req.status == "expired":
        return False, "Approval request has expired; a new approval is required.", req
    if req.status == "rejected":
        return False, "Approval request was rejected by a human operator.", req
    if req.status == "consumed":
        return False, "Approval request was already used; approvals are single-use.", req
    if req.status != "approved":
        return False, f"Approval request is still '{req.status}' and has not been approved.", req

    now = datetime.now(timezone.utc)
    if _ensure_utc(req.expires_at) <= now:
        req.status = "expired"
        db.flush()
        return False, "Approval request expired before execution.", req

    expected_hash = compute_action_hash(
        action_type=action_type,
        requested_command=requested_command,
        arguments=arguments,
        working_directory=working_directory,
        requested_permissions=requested_permissions,
    )
    if req.action_hash != expected_hash:
        return (
            False,
            "Approval hash mismatch: approved command/arguments/permissions do not match the requested execution.",
            req,
        )

    req.status = "consumed"
    db.flush()
    return True, "Approval verified and consumed.", req


def decide_approval(
    db: Session,
    *,
    request_uid: str,
    approve: bool,
    user: User,
    note: str = "",
) -> Tuple[bool, str, Optional[ApprovalRequest]]:
    """Approve, reject, or report expiration for a pending approval request."""
    expire_stale_approvals(db)
    req = db.query(ApprovalRequest).filter(ApprovalRequest.request_uid == request_uid).first()
    if not req:
        return False, "Approval request not found", None

    if req.status != "pending":
        return False, f"Cannot decide approval in '{req.status}' state", req

    now = datetime.now(timezone.utc)
    req.status = "approved" if approve else "rejected"
    req.decided_by_id = user.id
    req.decision_note = note.strip() or ("Approved by operator" if approve else "Rejected by operator")
    req.decided_at = now

    if req.event:
        req.event.execution_status = "approved" if approve else "rejected"

    db.flush()
    return True, f"Approval request {req.status}", req
