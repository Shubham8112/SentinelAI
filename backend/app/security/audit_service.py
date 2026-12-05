"""Tamper-evident audit logging with SHA-256 hash chaining."""

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models import AuditLog

GENESIS_HASH = "0" * 64

HASH_CHAIN_LIMITATION_NOTE = (
    "Hash chaining detects in-place modification, insertion, or mid-chain deletion of audit rows "
    "within SQLite. However, hash chaining alone cannot prevent an attacker with full database host "
    "access from deleting the entire database file or rewriting the entire chain from the genesis block "
    "unless hashes are periodically anchored to external immutable storage."
)


def _normalize_ts(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat()


def compute_audit_hash(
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
    prev_hash: str,
    timestamp: datetime,
) -> str:
    """Compute a deterministic SHA-256 hash for an audit log entry."""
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
        "explanation": explanation,
        "execution_status": execution_status,
        "prev_hash": prev_hash,
        "timestamp": _normalize_ts(timestamp),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    action_type: str,
    requested_operation: str,
    security_decision: str,
    risk_score: int = 0,
    policy_matched: str = "default",
    explanation: str = "",
    execution_status: str = "recorded",
    session_id: Optional[int] = None,
    agent_id: Optional[int] = None,
    actor_username: str = "system",
    event_uid: Optional[str] = None,
    timestamp: Optional[datetime] = None,
) -> AuditLog:
    """Append a tamper-evident entry to the audit log chain."""
    latest = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = latest.entry_hash if latest else GENESIS_HASH

    uid = event_uid or f"aud-{uuid.uuid4().hex[:16]}"
    ts = timestamp or datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    entry_hash = compute_audit_hash(
        event_uid=uid,
        session_id=session_id,
        agent_id=agent_id,
        actor_username=actor_username,
        action_type=action_type,
        requested_operation=requested_operation,
        risk_score=risk_score,
        security_decision=security_decision,
        policy_matched=policy_matched or "default",
        explanation=explanation,
        execution_status=execution_status,
        prev_hash=prev_hash,
        timestamp=ts,
    )

    entry = AuditLog(
        event_uid=uid,
        session_id=session_id,
        agent_id=agent_id,
        actor_username=actor_username,
        action_type=action_type,
        requested_operation=requested_operation,
        risk_score=risk_score,
        security_decision=security_decision,
        policy_matched=policy_matched or "default",
        explanation=explanation,
        execution_status=execution_status,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        timestamp=ts,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Verify the cryptographic integrity of the entire audit log hash chain."""
    entries: List[AuditLog] = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    total = len(entries)
    if total == 0:
        return {
            "valid": True,
            "total_entries": 0,
            "verified_entries": 0,
            "tampered_ids": [],
            "message": "Audit log is empty; nothing to verify.",
            "limitation_note": HASH_CHAIN_LIMITATION_NOTE,
        }

    expected_prev = GENESIS_HASH
    tampered_ids: List[int] = []
    verified = 0

    for entry in entries:
        recomputed = compute_audit_hash(
            event_uid=entry.event_uid,
            session_id=entry.session_id,
            agent_id=entry.agent_id,
            actor_username=entry.actor_username,
            action_type=entry.action_type,
            requested_operation=entry.requested_operation,
            risk_score=entry.risk_score,
            security_decision=entry.security_decision,
            policy_matched=entry.policy_matched,
            explanation=entry.explanation,
            execution_status=entry.execution_status,
            prev_hash=entry.prev_hash,
            timestamp=entry.timestamp,
        )
        link_valid = entry.prev_hash == expected_prev
        hash_valid = entry.entry_hash == recomputed

        if not link_valid or not hash_valid:
            tampered_ids.append(entry.id)
        else:
            verified += 1

        expected_prev = entry.entry_hash

    valid = len(tampered_ids) == 0
    message = (
        f"All {total} audit log entries passed SHA-256 chain verification."
        if valid
        else f"Integrity violation detected in {len(tampered_ids)} audit entry(s): {tampered_ids}."
    )

    return {
        "valid": valid,
        "total_entries": total,
        "verified_entries": verified,
        "tampered_ids": tampered_ids,
        "message": message,
        "limitation_note": HASH_CHAIN_LIMITATION_NOTE,
    }
