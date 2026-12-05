"""Main SOC dashboard metrics, timeline, and threat distribution APIs."""

from collections import defaultdict
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models import (
    AgentSession,
    ApprovalRequest,
    NetworkEvent,
    SecurityEvent,
    User,
)
from app.sandbox.executor import SandboxExecutor
from app.services.approval_service import expire_stale_approvals

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return live aggregate KPIs for the SentinelAI security dashboard."""
    expire_stale_approvals(db)
    db.commit()

    total_actions = db.query(func.count(SecurityEvent.id)).scalar() or 0
    allowed_actions = (
        db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.decision == "ALLOW").scalar() or 0
    )
    blocked_actions = (
        db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.decision == "BLOCK").scalar() or 0
    )
    review_actions = (
        db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.decision == "REVIEW").scalar() or 0
    )
    pending_approvals = (
        db.query(func.count(ApprovalRequest.id)).filter(ApprovalRequest.status == "pending").scalar() or 0
    )
    critical_threats = (
        db.query(func.count(SecurityEvent.id)).filter(SecurityEvent.risk_level == "critical").scalar() or 0
    )

    active_sessions = (
        db.query(func.count(AgentSession.id)).filter(AgentSession.status == "active").scalar() or 0
    )
    latest_session = db.query(AgentSession).order_by(AgentSession.started_at.desc(), AgentSession.id.desc()).first()

    net_total = db.query(func.count(NetworkEvent.id)).scalar() or 0
    net_blocked = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.decision == "BLOCK").scalar() or 0
    net_review = db.query(func.count(NetworkEvent.id)).filter(NetworkEvent.decision == "REVIEW").scalar() or 0

    recent_incidents = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.decision.in_(["BLOCK", "REVIEW"]))
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .limit(8)
        .all()
    )

    sandbox_status = SandboxExecutor().get_status()

    return {
        "total_actions": total_actions,
        "allowed_actions": allowed_actions,
        "blocked_actions": blocked_actions,
        "review_actions": review_actions,
        "pending_approvals": pending_approvals,
        "critical_threats": critical_threats,
        "active_sessions": active_sessions,
        "agent_status": latest_session.status if latest_session else "idle",
        "sandbox_mode": sandbox_status.mode,
        "docker_available": sandbox_status.docker_available,
        "network_summary": {
            "total": net_total,
            "blocked": net_blocked,
            "review": net_review,
            "allowed": max(0, net_total - net_blocked - net_review),
        },
        "recent_incidents": [
            {
                "event_uid": e.event_uid,
                "action_type": e.action_type,
                "target_operation": e.target_operation,
                "decision": e.decision,
                "risk_score": e.risk_score,
                "risk_level": e.risk_level,
                "threat_category": e.threat_category,
                "explanation": e.explanation,
                "timestamp": e.timestamp,
            }
            for e in recent_incidents
        ],
    }


@router.get("/activity")
def get_dashboard_activity(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return time-bucketed security events and recent command timeline."""
    events = (
        db.query(SecurityEvent)
        .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc())
        .limit(200)
        .all()
    )

    buckets = defaultdict(lambda: {"time": "", "allowed": 0, "blocked": 0, "review": 0, "total": 0})
    for e in events:
        key = e.timestamp.strftime("%H:%M") if e.timestamp else "00:00"
        b = buckets[key]
        b["time"] = key
        b["total"] += 1
        if e.decision == "ALLOW":
            b["allowed"] += 1
        elif e.decision == "BLOCK":
            b["blocked"] += 1
        else:
            b["review"] += 1

    timeline = [
        {
            "event_uid": e.event_uid,
            "action_type": e.action_type,
            "target_operation": e.target_operation,
            "decision": e.decision,
            "risk_score": e.risk_score,
            "risk_level": e.risk_level,
            "execution_status": e.execution_status,
            "timestamp": e.timestamp,
        }
        for e in reversed(events[-15:])
    ]

    return {
        "series": list(buckets.values()),
        "timeline": timeline,
    }


@router.get("/threat-distribution")
def get_threat_distribution(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return breakdown by risk level and threat category."""
    risk_rows = (
        db.query(SecurityEvent.risk_level, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.risk_level)
        .all()
    )
    category_rows = (
        db.query(SecurityEvent.threat_category, func.count(SecurityEvent.id))
        .filter(SecurityEvent.threat_category != "none")
        .group_by(SecurityEvent.threat_category)
        .all()
    )

    risk_map = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    for lvl, cnt in risk_rows:
        if lvl in risk_map:
            risk_map[lvl] = cnt

    return {
        "risk_distribution": [
            {"level": k, "count": v} for k, v in risk_map.items()
        ],
        "threat_categories": [
            {"category": cat, "count": cnt} for cat, cnt in category_rows
        ],
    }
