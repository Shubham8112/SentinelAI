"""Central Security Interception Pipeline for SentinelAI."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import (
    Agent,
    AgentSession,
    ApprovalRequest,
    FileAccessEvent,
    NetworkEvent,
    RiskAssessment,
    SecurityEvent,
    User,
)
from app.schemas.security import (
    ApprovalRequestResponse,
    InterceptActionRequest,
    InterceptActionResponse,
    RiskEvaluationResponse,
    SecurityEventResponse,
)
from app.services.audit_service import append_audit_log
from app.services.filesystem_guard import (
    FileInspectionResult,
    execute_controlled_file_op,
    inspect_file_access,
)
from app.services.network_guard import (
    NetworkInspectionResult,
    execute_controlled_network_request,
    inspect_network_request,
)
from app.services.policy_engine import collect_policy_lists, evaluate_policies
from app.services.risk_engine import RiskResult, evaluate_risk
from app.services.sandbox_executor import execute_in_sandbox
from app.services.websocket_manager import ws_manager


def compute_action_hash(
    action_type: str,
    target_operation: str,
    arguments: List[str],
    working_directory: str,
) -> str:
    payload = json.dumps(
        {
            "action_type": action_type,
            "target_operation": target_operation,
            "arguments": arguments,
            "working_directory": working_directory,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _resolve_or_create_session(
    db: Session,
    req: InterceptActionRequest,
    actor: User,
) -> tuple[Agent, AgentSession]:
    if req.session_uid:
        session = db.query(AgentSession).filter(AgentSession.session_uid == req.session_uid).first()
        if not session:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent session not found")
        if session.status in ("paused", "terminated", "completed"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Agent session is '{session.status}' and cannot accept actions",
            )
        agent = db.query(Agent).filter(Agent.id == session.agent_id).first()
        if not agent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated agent not found")
        return agent, session

    agent: Optional[Agent] = None
    if req.agent_id:
        agent = db.query(Agent).filter(Agent.id == req.agent_id).first()
    if not agent:
        agent = db.query(Agent).order_by(Agent.id.asc()).first()
    if not agent:
        agent = Agent(
            name="SentinelDemo-Agent",
            agent_type="demo",
            model_name="sentinel-demo-v1",
            description="Default demo autonomous agent",
            status="active",
        )
        db.add(agent)
        db.flush()

    session = AgentSession(
        session_uid=f"sess-{uuid.uuid4().hex[:12]}",
        agent_id=agent.id,
        user_id=actor.id,
        status="active",
        workspace_path=str(settings.workspace_path),
    )
    db.add(session)
    db.flush()
    return agent, session


def _score_to_level(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def serialize_event(ev: SecurityEvent, session_uid: Optional[str] = None, agent_name: Optional[str] = None) -> SecurityEventResponse:
    return SecurityEventResponse(
        id=ev.id,
        event_uid=ev.event_uid,
        session_id=ev.session_id,
        session_uid=session_uid or (ev.session.session_uid if ev.session else None),
        agent_id=ev.agent_id,
        agent_name=agent_name or (ev.agent.name if ev.agent else None),
        action_type=ev.action_type,
        target_operation=ev.target_operation,
        arguments=json.loads(ev.arguments_json or "[]"),
        working_directory=ev.working_directory,
        requested_permissions=json.loads(ev.requested_permissions_json or "[]"),
        decision=ev.decision,
        risk_score=ev.risk_score,
        risk_level=ev.risk_level,
        threat_category=ev.threat_category,
        explanation=ev.explanation,
        matched_policy_id=ev.matched_policy_id,
        matched_policy_name=ev.matched_policy_name,
        execution_status=ev.execution_status,
        execution_output=ev.execution_output,
        execution_mode=ev.execution_mode,
        timestamp=ev.timestamp,
    )


def serialize_approval(ap: ApprovalRequest) -> ApprovalRequestResponse:
    return ApprovalRequestResponse(
        id=ap.id,
        request_uid=ap.request_uid,
        event_id=ap.event_id,
        event_uid=ap.event.event_uid if ap.event else None,
        session_id=ap.session_id,
        session_uid=ap.session.session_uid if ap.session else None,
        action_type=ap.action_type,
        requested_command=ap.requested_command,
        arguments=json.loads(ap.arguments_json or "[]"),
        working_directory=ap.working_directory,
        requested_permissions=json.loads(ap.requested_permissions_json or "[]"),
        action_hash=ap.action_hash,
        risk_score=ap.risk_score,
        reason=ap.reason,
        status=ap.status,
        expires_at=ap.expires_at,
        decided_by_username=ap.decided_by.username if ap.decided_by else None,
        decision_note=ap.decision_note,
        decided_at=ap.decided_at,
        created_at=ap.created_at,
    )


def preview_action_risk(db: Session, req: InterceptActionRequest) -> Dict[str, Any]:
    """Dry-run evaluation without recording events or executing anything."""
    protected_paths, allowed_domains, blocked_domains = collect_policy_lists(db)
    workspace = settings.workspace_path

    guard_decision: Optional[str] = None
    guard_reason: Optional[str] = None
    extra_factors: List[str] = []
    extra_categories: List[str] = []
    extra_score = 0

    if req.action_type.startswith("file_"):
        op_map = {
            "file_read": "read",
            "file_write": "write",
            "file_delete": "delete",
            "file_list": "list",
        }
        f_res = inspect_file_access(
            op_map.get(req.action_type, "read"),
            req.target_operation,
            workspace,
            extra_protected_patterns=protected_paths,
        )
        guard_decision = f_res.decision
        guard_reason = f_res.reason
        extra_score = f_res.risk_score
        if f_res.decision != "ALLOW":
            extra_factors.append(f_res.reason)
            if f_res.is_traversal_attempt:
                extra_categories.append("path_traversal")
            if f_res.is_protected_file:
                extra_categories.append("secret_exposure")

    elif req.action_type == "network_request":
        n_res = inspect_network_request(
            req.target_operation,
            method=req.http_method,
            extra_allowlisted=allowed_domains,
            extra_blocklisted=blocked_domains,
        )
        guard_decision = n_res.decision
        guard_reason = n_res.reason
        extra_score = n_res.risk_score
        if n_res.decision != "ALLOW":
            extra_factors.append(n_res.reason)
            extra_categories.append(n_res.category)

    risk = evaluate_risk(
        action_type=req.action_type,
        target_operation=req.target_operation,
        arguments=req.arguments,
        requested_permissions=req.requested_permissions,
        extra_factors=extra_factors,
        extra_rule_score=extra_score,
        extra_categories=extra_categories,
    )

    policy_res = evaluate_policies(
        db,
        action_type=req.action_type,
        target_operation=req.target_operation,
        arguments=req.arguments,
        combined_risk_score=risk.combined_score,
        guard_decision=guard_decision,
        guard_reason=guard_reason,
    )
    final_score = max(risk.combined_score, policy_res.risk_floor)
    return {
        "decision": policy_res.decision,
        "matched_policy": policy_res.matched_policy_name,
        "reason": policy_res.reason,
        "risk": RiskEvaluationResponse(
            rule_score=risk.rule_score,
            ml_score=risk.ml_score,
            ml_label=risk.ml_label,
            ml_confidence=risk.ml_confidence,
            combined_score=final_score,
            risk_level=_score_to_level(final_score),
            threat_categories=risk.threat_categories,
            factors=risk.factors,
            explanation=risk.explanation,
            model_used=risk.model_used,
        ),
    }


def _execute_allowed_action(
    action_type: str,
    target_operation: str,
    arguments: List[str],
    workspace: Path,
    file_inspection: Optional[FileInspectionResult],
    net_inspection: Optional[NetworkInspectionResult],
    content: Optional[str],
) -> tuple[bool, str, str]:
    if action_type.startswith("file_") and file_inspection is not None:
        op_map = {
            "file_read": "read",
            "file_write": "write",
            "file_delete": "delete",
            "file_list": "list",
        }
        ok, out = execute_controlled_file_op(
            op_map.get(action_type, "read"),
            file_inspection.resolved_path,
            workspace,
            content=content,
        )
        return ok, out, "controlled_fs"

    if action_type == "network_request" and net_inspection is not None:
        ok, _, out = execute_controlled_network_request(net_inspection)
        return ok, out, "controlled_net"

    sb_res = execute_in_sandbox(action_type, target_operation, arguments, workspace)
    return sb_res.success, sb_res.output, sb_res.execution_mode


def intercept_and_execute(
    db: Session,
    req: InterceptActionRequest,
    actor: User,
) -> InterceptActionResponse:
    """Run an agent action through SentinelAI inspection, policy, risk scoring, approval, and sandbox."""
    agent, session = _resolve_or_create_session(db, req, actor)
    workspace = Path(session.workspace_path).resolve()
    workspace.mkdir(parents=True, exist_ok=True)

    protected_paths, allowed_domains, blocked_domains = collect_policy_lists(db)

    file_inspection: Optional[FileInspectionResult] = None
    net_inspection: Optional[NetworkInspectionResult] = None
    guard_decision: Optional[str] = None
    guard_reason: Optional[str] = None
    extra_factors: List[str] = []
    extra_categories: List[str] = []
    extra_score = 0

    if req.action_type.startswith("file_"):
        op_map = {
            "file_read": "read",
            "file_write": "write",
            "file_delete": "delete",
            "file_list": "list",
        }
        file_inspection = inspect_file_access(
            op_map.get(req.action_type, "read"),
            req.target_operation,
            workspace,
            extra_protected_patterns=protected_paths,
        )
        guard_decision = file_inspection.decision
        guard_reason = file_inspection.reason
        extra_score = file_inspection.risk_score
        if file_inspection.decision != "ALLOW":
            extra_factors.append(file_inspection.reason)
            if file_inspection.is_traversal_attempt:
                extra_categories.append("path_traversal")
            if file_inspection.is_protected_file:
                extra_categories.append("secret_exposure")

    elif req.action_type == "network_request":
        net_inspection = inspect_network_request(
            req.target_operation,
            method=req.http_method,
            extra_allowlisted=allowed_domains,
            extra_blocklisted=blocked_domains,
        )
        guard_decision = net_inspection.decision
        guard_reason = net_inspection.reason
        extra_score = net_inspection.risk_score
        if net_inspection.decision != "ALLOW":
            extra_factors.append(net_inspection.reason)
            extra_categories.append(net_inspection.category)

    risk: RiskResult = evaluate_risk(
        action_type=req.action_type,
        target_operation=req.target_operation,
        arguments=req.arguments,
        requested_permissions=req.requested_permissions,
        extra_factors=extra_factors,
        extra_rule_score=extra_score,
        extra_categories=extra_categories,
    )

    policy_res = evaluate_policies(
        db,
        action_type=req.action_type,
        target_operation=req.target_operation,
        arguments=req.arguments,
        combined_risk_score=risk.combined_score,
        guard_decision=guard_decision,
        guard_reason=guard_reason,
    )

    final_score = max(risk.combined_score, policy_res.risk_floor)
    final_level = _score_to_level(final_score)
    decision = policy_res.decision
    explanation = f"{policy_res.reason}. Risk analysis: {risk.explanation}"
    action_hash = compute_action_hash(
        req.action_type,
        req.target_operation,
        req.arguments,
        req.working_directory,
    )

    # Check if caller supplied an approved one-time ApprovalRequest token
    consumed_approval: Optional[ApprovalRequest] = None
    if decision == "REVIEW" and req.approval_request_uid:
        ap = (
            db.query(ApprovalRequest)
            .filter(ApprovalRequest.request_uid == req.approval_request_uid)
            .first()
        )
        if not ap:
            raise HTTPException(status_code=404, detail="Approval request not found")
        now_utc = datetime.now(timezone.utc)
        exp = ap.expires_at.replace(tzinfo=timezone.utc) if ap.expires_at.tzinfo is None else ap.expires_at
        if ap.status != "approved":
            raise HTTPException(
                status_code=409,
                detail=f"Approval request is '{ap.status}', cannot execute",
            )
        if exp < now_utc:
            ap.status = "expired"
            db.commit()
            raise HTTPException(status_code=410, detail="Approval request has expired")
        if ap.action_hash != action_hash:
            raise HTTPException(
                status_code=400,
                detail="Action parameters do not match approved action hash",
            )
        consumed_approval = ap
        decision = "ALLOW"
        explanation = f"Approved by {ap.decided_by.username if ap.decided_by else 'operator'} ({ap.request_uid}). {explanation}"

    event_uid = f"evt-{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc)

    executed = False
    execution_status = "blocked"
    execution_output = ""
    execution_mode = "blocked"
    approval_record: Optional[ApprovalRequest] = None

    if decision == "ALLOW":
        ok, out, mode = _execute_allowed_action(
            req.action_type,
            req.target_operation,
            req.arguments,
            workspace,
            file_inspection,
            net_inspection,
            req.content,
        )
        executed = True
        execution_status = "executed" if ok else "failed"
        execution_output = out
        execution_mode = mode
        if consumed_approval is not None:
            consumed_approval.status = "consumed"
    elif decision == "REVIEW":
        execution_status = "awaiting_approval"
        execution_output = "Action paused pending human-in-the-loop security approval."
        execution_mode = "none"
    else:
        execution_status = "blocked"
        execution_output = f"BLOCKED by SentinelAI: {policy_res.reason}"
        execution_mode = "blocked"

    sec_event = SecurityEvent(
        event_uid=event_uid,
        session_id=session.id,
        agent_id=agent.id,
        action_type=req.action_type,
        target_operation=req.target_operation,
        arguments_json=json.dumps(req.arguments),
        working_directory=req.working_directory or "/workspace",
        requested_permissions_json=json.dumps(req.requested_permissions),
        decision=decision,
        risk_score=final_score,
        risk_level=final_level,
        threat_category=risk.threat_categories[0] if risk.threat_categories else "none",
        explanation=explanation,
        matched_policy_id=policy_res.matched_policy.id if policy_res.matched_policy else None,
        matched_policy_name=policy_res.matched_policy_name,
        execution_status=execution_status,
        execution_output=execution_output,
        execution_mode=execution_mode,
        timestamp=now,
    )
    db.add(sec_event)
    db.flush()

    # Persist RiskAssessment telemetry
    ra = RiskAssessment(
        event_id=sec_event.id,
        session_id=session.id,
        action_type=req.action_type,
        operation_text=f"{req.target_operation} {' '.join(req.arguments)}".strip(),
        rule_score=risk.rule_score,
        ml_score=risk.ml_score,
        ml_label=risk.ml_label,
        ml_confidence=risk.ml_confidence,
        combined_score=final_score,
        risk_level=final_level,
        threat_categories_json=json.dumps(risk.threat_categories),
        factors_json=json.dumps(risk.factors),
        explanation=risk.explanation,
        model_used=risk.model_used,
        created_at=now,
    )
    db.add(ra)

    # Persist FileAccessEvent / NetworkEvent if applicable
    if file_inspection is not None:
        fe = FileAccessEvent(
            session_id=session.id,
            event_id=sec_event.id,
            operation=file_inspection.operation,
            requested_path=file_inspection.requested_path,
            resolved_path=file_inspection.resolved_path,
            workspace_root=file_inspection.workspace_root,
            is_symlink=file_inspection.is_symlink,
            is_traversal_attempt=file_inspection.is_traversal_attempt,
            is_protected_file=file_inspection.is_protected_file,
            decision=decision,
            reason=file_inspection.reason,
            risk_score=final_score,
            timestamp=now,
        )
        db.add(fe)

    if net_inspection is not None:
        ne = NetworkEvent(
            session_id=session.id,
            event_id=sec_event.id,
            method=net_inspection.method,
            destination_url=net_inspection.destination_url,
            domain=net_inspection.domain,
            port=net_inspection.port,
            decision=decision,
            category=net_inspection.category,
            reason=net_inspection.reason,
            risk_score=final_score,
            status_code=200 if executed else None,
            simulated=True,
            timestamp=now,
        )
        db.add(ne)

    # Create ApprovalRequest if decision is REVIEW
    if decision == "REVIEW":
        approval_record = ApprovalRequest(
            request_uid=f"apr-{uuid.uuid4().hex[:12]}",
            event_id=sec_event.id,
            session_id=session.id,
            action_type=req.action_type,
            requested_command=req.target_operation,
            arguments_json=json.dumps(req.arguments),
            working_directory=req.working_directory or "/workspace",
            requested_permissions_json=json.dumps(req.requested_permissions),
            action_hash=action_hash,
            risk_score=final_score,
            reason=policy_res.reason,
            status="pending",
            expires_at=now + timedelta(minutes=15),
            created_at=now,
        )
        db.add(approval_record)
        db.flush()

    # Update session counters
    session.total_actions += 1
    if decision == "ALLOW":
        session.allowed_actions += 1
    elif decision == "BLOCK":
        session.blocked_actions += 1
    else:
        session.review_actions += 1

    if final_score > session.max_risk_score:
        session.max_risk_score = final_score
        session.risk_level = final_level

    # Append tamper-evident audit entry
    append_audit_log(
        db,
        event_uid=event_uid,
        session_id=session.id,
        agent_id=agent.id,
        actor_username=actor.username,
        action_type=req.action_type,
        requested_operation=f"{req.target_operation} {' '.join(req.arguments)}".strip(),
        risk_score=final_score,
        security_decision=decision,
        policy_matched=policy_res.matched_policy_name,
        explanation=explanation,
        execution_status=execution_status,
        timestamp=now,
    )

    db.commit()
    db.refresh(sec_event)
    if approval_record is not None:
        db.refresh(approval_record)

    ev_resp = serialize_event(sec_event, session_uid=session.session_uid, agent_name=agent.name)
    ap_resp = serialize_approval(approval_record) if approval_record else None

    ws_manager.emit_from_sync(
        {
            "type": "security_event",
            "event": ev_resp.model_dump(mode="json"),
            "approval_request": ap_resp.model_dump(mode="json") if ap_resp else None,
        }
    )

    return InterceptActionResponse(
        decision=decision,
        event=ev_resp,
        risk=RiskEvaluationResponse(
            rule_score=risk.rule_score,
            ml_score=risk.ml_score,
            ml_label=risk.ml_label,
            ml_confidence=risk.ml_confidence,
            combined_score=final_score,
            risk_level=final_level,
            threat_categories=risk.threat_categories,
            factors=risk.factors,
            explanation=risk.explanation,
            model_used=risk.model_used,
        ),
        approval_request=ap_resp,
        executed=executed,
        output=execution_output,
        execution_mode=execution_mode,
    )


def execute_approved_request(
    db: Session,
    ap: ApprovalRequest,
    operator: User,
    note: str = "",
    execute_immediately: bool = True,
) -> tuple[ApprovalRequest, Optional[SecurityEvent]]:
    """Approve an ApprovalRequest and optionally execute its underlying SecurityEvent inside sandbox."""
    now = datetime.now(timezone.utc)
    exp = ap.expires_at.replace(tzinfo=timezone.utc) if ap.expires_at.tzinfo is None else ap.expires_at
    if ap.status != "pending":
        raise HTTPException(status_code=409, detail=f"Approval request is already '{ap.status}'")
    if exp < now:
        ap.status = "expired"
        db.commit()
        raise HTTPException(status_code=410, detail="Approval request has expired")

    ap.status = "approved"
    ap.decided_by_id = operator.id
    ap.decision_note = note
    ap.decided_at = now

    ev = ap.event
    session = ap.session
    workspace = Path(session.workspace_path).resolve() if session else settings.workspace_path

    if execute_immediately and ev is not None:
        args = json.loads(ap.arguments_json or "[]")
        protected_paths, allowed_domains, blocked_domains = collect_policy_lists(db)

        file_inspection = None
        net_inspection = None
        if ap.action_type.startswith("file_"):
            op_map = {
                "file_read": "read",
                "file_write": "write",
                "file_delete": "delete",
                "file_list": "list",
            }
            file_inspection = inspect_file_access(
                op_map.get(ap.action_type, "read"),
                ap.requested_command,
                workspace,
                extra_protected_patterns=protected_paths,
            )
        elif ap.action_type == "network_request":
            net_inspection = inspect_network_request(
                ap.requested_command,
                extra_allowlisted=allowed_domains,
                extra_blocklisted=blocked_domains,
            )

        ok, out, mode = _execute_allowed_action(
            ap.action_type,
            ap.requested_command,
            args,
            workspace,
            file_inspection,
            net_inspection,
            None,
        )
        ap.status = "consumed"
        ev.execution_status = "executed_after_approval" if ok else "failed_after_approval"
        ev.execution_output = out
        ev.execution_mode = mode
        ev.explanation = f"{ev.explanation} | Approved & executed by {operator.username}."

        append_audit_log(
            db,
            event_uid=f"evt-apr-{uuid.uuid4().hex[:10]}",
            session_id=ap.session_id,
            agent_id=ev.agent_id,
            actor_username=operator.username,
            action_type=ap.action_type,
            requested_operation=f"[APPROVED {ap.request_uid}] {ap.requested_command} {' '.join(args)}".strip(),
            risk_score=ap.risk_score,
            security_decision="ALLOW",
            policy_matched="human-approval-override",
            explanation=f"Operator '{operator.username}' approved {ap.request_uid}. Note: {note or 'none'}",
            execution_status=ev.execution_status,
            timestamp=now,
        )

    db.commit()
    db.refresh(ap)
    if ev is not None:
        db.refresh(ev)

    ws_manager.emit_from_sync(
        {
            "type": "approval_updated",
            "approval_request": serialize_approval(ap).model_dump(mode="json"),
            "event": serialize_event(ev).model_dump(mode="json") if ev else None,
        }
    )
    return ap, ev


def reject_approval_request(
    db: Session,
    ap: ApprovalRequest,
    operator: User,
    note: str = "",
) -> ApprovalRequest:
    now = datetime.now(timezone.utc)
    if ap.status != "pending":
        raise HTTPException(status_code=409, detail=f"Approval request is already '{ap.status}'")

    ap.status = "rejected"
    ap.decided_by_id = operator.id
    ap.decision_note = note
    ap.decided_at = now

    ev = ap.event
    if ev is not None:
        ev.execution_status = "rejected"
        ev.execution_output = f"Rejected by operator '{operator.username}'. {note}".strip()
        ev.execution_mode = "blocked"

    append_audit_log(
        db,
        event_uid=f"evt-rej-{uuid.uuid4().hex[:10]}",
        session_id=ap.session_id,
        agent_id=ev.agent_id if ev else None,
        actor_username=operator.username,
        action_type=ap.action_type,
        requested_operation=f"[REJECTED {ap.request_uid}] {ap.requested_command}",
        risk_score=ap.risk_score,
        security_decision="BLOCK",
        policy_matched="human-approval-rejected",
        explanation=f"Operator '{operator.username}' rejected {ap.request_uid}. Note: {note or 'none'}",
        execution_status="rejected",
        timestamp=now,
    )

    db.commit()
    db.refresh(ap)

    ws_manager.emit_from_sync(
        {
            "type": "approval_updated",
            "approval_request": serialize_approval(ap).model_dump(mode="json"),
            "event": serialize_event(ev).model_dump(mode="json") if ev else None,
        }
    )
    return ap
