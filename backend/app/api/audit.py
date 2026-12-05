"""Tamper-evident security audit log query, chain verification, and CSV export APIs."""

import csv
import io
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models import AuditLog, User
from app.security.audit_service import verify_audit_chain

router = APIRouter(prefix="/api/audit", tags=["Audit Logs"])


def _apply_audit_filters(
    query,
    search: Optional[str],
    decision: Optional[str],
    min_risk: Optional[int],
    max_risk: Optional[int],
    start_date: Optional[str],
    end_date: Optional[str],
):
    if decision:
        query = query.filter(AuditLog.security_decision == decision.upper())
    if min_risk is not None:
        query = query.filter(AuditLog.risk_score >= min_risk)
    if max_risk is not None:
        query = query.filter(AuditLog.risk_score <= max_risk)
    if start_date:
        try:
            dt = datetime.fromisoformat(start_date.replace("Z", "+00:00"))
            query = query.filter(AuditLog.timestamp >= dt)
        except ValueError:
            pass
    if end_date:
        try:
            dt = datetime.fromisoformat(end_date.replace("Z", "+00:00"))
            query = query.filter(AuditLog.timestamp <= dt)
        except ValueError:
            pass
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            (AuditLog.requested_operation.ilike(like))
            | (AuditLog.policy_matched.ilike(like))
            | (AuditLog.actor_username.ilike(like))
            | (AuditLog.action_type.ilike(like))
            | (AuditLog.explanation.ilike(like))
        )
    return query


@router.get("")
def list_audit_logs(
    search: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    min_risk: Optional[int] = Query(default=None, ge=0, le=100),
    max_risk: Optional[int] = Query(default=None, ge=0, le=100),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=1000),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Query audit log records with search, risk, decision, and date filters."""
    query = _apply_audit_filters(
        db.query(AuditLog), search, decision, min_risk, max_risk, start_date, end_date
    )
    rows = query.order_by(AuditLog.id.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "event_uid": r.event_uid,
            "session_id": r.session_id,
            "agent_id": r.agent_id,
            "actor_username": r.actor_username,
            "action_type": r.action_type,
            "requested_operation": r.requested_operation,
            "risk_score": r.risk_score,
            "security_decision": r.security_decision,
            "policy_matched": r.policy_matched,
            "explanation": r.explanation,
            "execution_status": r.execution_status,
            "prev_hash": r.prev_hash,
            "entry_hash": r.entry_hash,
            "timestamp": r.timestamp,
        }
        for r in rows
    ]


@router.get("/verify")
def verify_audit_integrity(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify SHA-256 hash chain integrity across all audit log entries."""
    return verify_audit_chain(db)


@router.get("/export")
def export_audit_csv(
    search: Optional[str] = Query(default=None),
    decision: Optional[str] = Query(default=None),
    min_risk: Optional[int] = Query(default=None, ge=0, le=100),
    max_risk: Optional[int] = Query(default=None, ge=0, le=100),
    start_date: Optional[str] = Query(default=None),
    end_date: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Export filtered audit logs as a downloadable CSV file."""
    query = _apply_audit_filters(
        db.query(AuditLog), search, decision, min_risk, max_risk, start_date, end_date
    )
    rows = query.order_by(AuditLog.id.asc()).all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "event_uid",
            "session_id",
            "agent_id",
            "actor_username",
            "action_type",
            "requested_operation",
            "risk_score",
            "security_decision",
            "policy_matched",
            "execution_status",
            "prev_hash",
            "entry_hash",
            "timestamp",
            "explanation",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r.id,
                r.event_uid,
                r.session_id,
                r.agent_id,
                r.actor_username,
                r.action_type,
                r.requested_operation,
                r.risk_score,
                r.security_decision,
                r.policy_matched,
                r.execution_status,
                r.prev_hash,
                r.entry_hash,
                r.timestamp.isoformat() if r.timestamp else "",
                r.explanation,
            ]
        )

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinelai_audit_logs.csv"},
    )
