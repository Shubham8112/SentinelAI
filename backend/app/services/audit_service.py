"""Tamper-evident hash-chained audit logging service."""

from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, Optional
from sqlalchemy.orm import Session

from app.models import AuditLog


GENESIS_HASH = "0" * 64


def _normalize_ts(ts: datetime) -> str:
    """Normalize datetime to canonical UTC string independent of SQLite tz stripping."""
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f")


def compute_entry_hash(
    event_uid: str,
    session_id: Optional[int],
    agent_id: Optional[int],
    actor_username: str,
    action_type: str,
    requested_operation: str,
    risk_score: int,
    security_decision: str,
    policy_matched: str,
    execution_status: str,
    timestamp: datetime,
    prev_hash: str,
) -> str:
    payload = {
        "event_uid": event_uid,
        "session_id": session_id,
        "agent_id": agent_id,
        "actor_username": actor_username,
        "action_type": action_type,
        "requested_operation": requested_operation,
        "risk_score": risk_score,
        "security_decision": security_decision,
        "policy_matched": policy_matched,
        "execution_status": execution_status,
        "timestamp": _normalize_ts(timestamp),
        "prev_hash": prev_hash,
    }
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    *,
    event_uid: str,
    session_id: Optional[int],
    agent_id: Optional[int],
    actor_username: str,
    action_type: str,
    requested_operation: str,
    risk_score: int,
    security_decision: str,
    policy_matched: str,
    explanation: str,
    execution_status: str,
    timestamp: Optional[datetime] = None,
) -> AuditLog:
    """Append a cryptographically chained entry to the AuditLog table."""
    last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH

    ts = timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    entry_hash = compute_entry_hash(
        event_uid=event_uid,
        session_id=session_id,
        agent_id=agent_id,
        actor_username=actor_username,
        action_type=action_type,
        requested_operation=requested_operation,
        risk_score=risk_score,
        security_decision=security_decision,
        policy_matched=policy_matched,
        execution_status=execution_status,
        timestamp=ts,
        prev_hash=prev_hash,
    )

    record = AuditLog(
        event_uid=event_uid,
        session_id=session_id,
        agent_id=agent_id,
        actor_username=actor_username,
        action_type=action_type,
        requested_operation=requested_operation,
        risk_score=risk_score,
        security_decision=security_decision,
        policy_matched=policy_matched,
        explanation=explanation,
        execution_status=execution_status,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        timestamp=ts,
    )
    db.add(record)
    db.flush()
    return record


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Verify the entire AuditLog hash chain from genesis to latest entry."""
    entries = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    total = len(entries)
    if total == 0:
        return {
            "valid": True,
            "total_entries": 0,
            "verified_entries": 0,
            "broken_at_id": None,
            "message": "Audit log is empty (genesis state verified).",
        }

    expected_prev = GENESIS_HASH
    verified = 0
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": total,
                "verified_entries": verified,
                "broken_at_id": entry.id,
                "message": f"Chain linkage mismatch at audit entry ID {entry.id}: expected prev_hash {expected_prev[:12]}..., found {entry.prev_hash[:12]}...",
            }

        recomputed = compute_entry_hash(
            event_uid=entry.event_uid,
            session_id=entry.session_id,
            agent_id=entry.agent_id,
            actor_username=entry.actor_username,
            action_type=entry.action_type,
            requested_operation=entry.requested_operation,
            risk_score=entry.risk_score,
            security_decision=entry.security_decision,
            policy_matched=entry.policy_matched,
            execution_status=entry.execution_status,
            timestamp=entry.timestamp,
            prev_hash=entry.prev_hash,
        )
        if recomputed != entry.entry_hash:
            return {
                "valid": False,
                "total_entries": total,
                "verified_entries": verified,
                "broken_at_id": entry.id,
                "message": f"Tampering detected at audit entry ID {entry.id}: entry_hash mismatch!",
            }

        expected_prev = entry.entry_hash
        verified += 1

    return {
        "valid": True,
        "total_entries": total,
        "verified_entries": verified,
        "broken_at_id": None,
        "message": f"All {total} audit log entries verified intact with unbroken SHA-256 hash chain.",
    }
