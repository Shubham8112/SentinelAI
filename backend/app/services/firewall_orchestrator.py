"""Central runtime firewall orchestrator connecting policy, guards, ML risk, sandbox, and audit logs."""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.ai.risk_engine import risk_engine
from app.firewall.policy_engine import PolicyEngine, PolicyEvaluationResult, score_to_risk_level
from app.models import (
    AgentSession,
    FileAccessEvent,
    NetworkEvent,
    RiskAssessment,
    SecurityEvent,
    SecurityPolicy,
)
from app.sandbox.executor import SandboxExecutor
from app.security.audit_service import record_audit_event
from app.security.filesystem_guard import FilesystemGuard
from app.security.network_guard import NetworkGuard
from app.services.approval_service import (
    create_approval_request,
    verify_and_consume_approval,
)
from app.services.ws_manager import broadcaster


class FirewallOrchestrator:
    """Single enforcement gate for all agent actions (commands, files, network, packages)."""

    def __init__(self, workspace_root: Optional[Path] = None):
        self.workspace_root = workspace_root
        self.policy_engine = PolicyEngine(workspace_root=workspace_root)
        self.fs_guard = FilesystemGuard(workspace_root=workspace_root)
        self.net_guard = NetworkGuard()
        self.sandbox = SandboxExecutor(workspace_root=workspace_root)

    def _get_session_and_policy_lists(
        self, db: Session, session_id: Optional[int]
    ) -> tuple[Optional[AgentSession], Dict[str, List[str]]]:
        session_obj = None
        if session_id is not None:
            session_obj = db.query(AgentSession).filter(AgentSession.id == session_id).first()

        active_policies = (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.enabled.is_(True))
            .all()
        )
        lists = PolicyEngine._extract_policy_lists(active_policies)
        return session_obj, lists

    @staticmethod
    def _update_session_counters(
        session_obj: Optional[AgentSession],
        decision: str,
        risk_score: int,
    ) -> None:
        if session_obj is None:
            return
        session_obj.total_actions += 1
        if decision == "ALLOW":
            session_obj.allowed_actions += 1
        elif decision == "BLOCK":
            session_obj.blocked_actions += 1
        elif decision == "REVIEW":
            session_obj.review_actions += 1

        if risk_score > session_obj.max_risk_score:
            session_obj.max_risk_score = risk_score
            session_obj.risk_level = score_to_risk_level(risk_score)

    def process_action(
        self,
        db: Session,
        *,
        action_type: str,
        operation: str,
        arguments: Optional[List[str]] = None,
        working_directory: str = "",
        requested_permissions: Optional[List[str]] = None,
        content: Optional[str] = None,
        method: str = "GET",
        execute: bool = False,
        approval_uid: Optional[str] = None,
        session_id: Optional[int] = None,
        agent_id: Optional[int] = None,
        actor_username: str = "agent",
        live_network: bool = False,
    ) -> Dict[str, Any]:
        """Evaluate (and optionally execute) an agent action through the complete firewall pipeline."""
        args = arguments or []
        perms = requested_permissions or []
        session_obj, policy_lists = self._get_session_and_policy_lists(db, session_id)

        if session_obj is not None:
            if session_obj.status in ("paused", "terminated"):
                raise ValueError(f"Agent session '{session_obj.session_uid}' is {session_obj.status} and cannot execute actions.")
            if agent_id is None:
                agent_id = session_obj.agent_id

        # Step 1: Deterministic Policy / Guard Evaluation
        fs_eval = None
        net_eval = None

        if action_type in ("file_read", "file_write", "file_create", "file_modify", "file_delete", "file_list"):
            op_map = {
                "file_read": "read",
                "file_write": "write",
                "file_create": "create",
                "file_modify": "modify",
                "file_delete": "delete",
                "file_list": "list",
            }
            fs_op = op_map[action_type]
            fs_eval = self.fs_guard.evaluate_path(
                operation,
                operation=fs_op,
                extra_protected=policy_lists["protected_paths"],
            )
            eval_res = PolicyEvaluationResult(
                decision=fs_eval.decision,
                risk_score=fs_eval.risk_score,
                risk_level=score_to_risk_level(fs_eval.risk_score),
                threat_category=fs_eval.threat_category,
                explanation=fs_eval.reason,
                matched_policy_id=None,
                matched_policy_name=(
                    "Protect Sensitive Secrets & Keys"
                    if fs_eval.is_protected_file or fs_eval.is_traversal_attempt
                    else "workspace-filesystem-policy"
                ),
                factors=[fs_eval.reason],
                requested_permissions=perms or [f"filesystem_{fs_op}"],
            )
        elif action_type == "network_request":
            net_eval = self.net_guard.evaluate_request(
                url=operation,
                method=method,
                extra_allowed=policy_lists["allowed_domains"],
                extra_blocked=policy_lists["blocked_domains"],
            )
            eval_res = PolicyEvaluationResult(
                decision=net_eval.decision,
                risk_score=net_eval.risk_score,
                risk_level=score_to_risk_level(net_eval.risk_score),
                threat_category=net_eval.threat_category,
                explanation=net_eval.reason,
                matched_policy_id=None,
                matched_policy_name=(
                    "Block Known Exfiltration & Untrusted Paste Domains"
                    if net_eval.decision == "BLOCK"
                    else ("Allow Trusted Package Registries & Code Hosts" if net_eval.decision == "ALLOW" else "network-unknown-domain-review")
                ),
                factors=[net_eval.reason],
                requested_permissions=perms or ["network_outbound"],
            )
        else:
            # command or package_install
            eval_res = self.policy_engine.evaluate_command(
                command=operation,
                arguments=args,
                working_directory=working_directory or None,
                requested_permissions=perms,
                db=db,
            )

        # Step 2: Hybrid Risk Assessment (Rules + Scikit-learn)
        op_summary = f"{operation} {' '.join(args)}".strip()
        hybrid_risk = risk_engine.assess(
            action_type=action_type,
            operation_text=op_summary,
            rule_score=eval_res.risk_score,
            rule_decision=eval_res.decision,
            threat_category=eval_res.threat_category,
            rule_factors=eval_res.factors,
            rule_explanation=eval_res.explanation,
        )

        # Step 3: Check human approval binding if execution requested on REVIEW action
        approval_req = None
        execution_status = "evaluated"
        execution_output = ""
        execution_mode = "none"
        executed = False
        final_decision = eval_res.decision

        if execute:
            if final_decision == "BLOCK":
                execution_status = "blocked"
                execution_output = f"BLOCKED BY SENTINELAI FIREWALL: {eval_res.explanation}"
                execution_mode = "blocked"
            elif final_decision == "REVIEW":
                if approval_uid:
                    ok, msg, matched_req = verify_and_consume_approval(
                        db,
                        request_uid=approval_uid,
                        action_type=action_type,
                        requested_command=operation,
                        arguments=args,
                        working_directory=working_directory,
                        requested_permissions=eval_res.requested_permissions,
                    )
                    if not ok:
                        execution_status = "blocked"
                        execution_output = f"APPROVAL VERIFICATION FAILED: {msg}"
                        execution_mode = "blocked"
                    else:
                        final_decision = "ALLOW"
                        approval_req = matched_req
                else:
                    execution_status = "pending_approval"
                    execution_output = f"HOLD FOR HUMAN APPROVAL: {eval_res.explanation}"
                    execution_mode = "none"

            # Execute only if final_decision == "ALLOW"
            if final_decision == "ALLOW":
                if fs_eval is not None:
                    op_map = {
                        "file_read": "read",
                        "file_write": "write",
                        "file_create": "create",
                        "file_modify": "modify",
                        "file_delete": "delete",
                        "file_list": "list",
                    }
                    _, ok, out = self.fs_guard.execute_operation(
                        op_map[action_type],
                        operation,
                        content=content,
                        allow_reviewed=(approval_req is not None),
                        extra_protected=policy_lists["protected_paths"],
                    )
                    executed = ok
                    execution_status = "executed" if ok else "failed"
                    execution_output = out
                    execution_mode = "controlled_fs"
                elif net_eval is not None:
                    _, ok, status_code, out, simulated = self.net_guard.execute_controlled_request(
                        url=operation,
                        method=method,
                        allow_reviewed=(approval_req is not None),
                        live_fetch=live_network,
                        extra_allowed=policy_lists["allowed_domains"],
                        extra_blocked=policy_lists["blocked_domains"],
                    )
                    executed = ok
                    execution_status = "executed" if ok else "failed"
                    execution_output = out
                    execution_mode = "controlled_net"
                else:
                    sbx = self.sandbox.execute_command(
                        command=operation,
                        arguments=args,
                        allow_network=("package_install" in eval_res.requested_permissions),
                    )
                    executed = sbx.success
                    execution_status = "executed" if sbx.success else "failed"
                    execution_output = (sbx.stdout or sbx.stderr or sbx.isolation_notice).strip()
                    execution_mode = sbx.execution_mode

        # Step 4: Persist SecurityEvent
        event_uid = f"evt-{uuid.uuid4().hex[:14]}"
        now = datetime.now(timezone.utc)
        sec_event = SecurityEvent(
            event_uid=event_uid,
            session_id=session_obj.id if session_obj else None,
            agent_id=agent_id,
            action_type=action_type,
            target_operation=operation,
            arguments_json=json.dumps(args),
            working_directory=working_directory or str(self.fs_guard.workspace_root),
            requested_permissions_json=json.dumps(eval_res.requested_permissions),
            decision=eval_res.decision,
            risk_score=hybrid_risk.combined_score,
            risk_level=hybrid_risk.risk_level,
            threat_category=eval_res.threat_category,
            explanation=hybrid_risk.explanation,
            matched_policy_id=eval_res.matched_policy_id,
            matched_policy_name=eval_res.matched_policy_name,
            execution_status=execution_status,
            execution_output=execution_output,
            execution_mode=execution_mode,
            timestamp=now,
        )
        db.add(sec_event)
        db.flush()

        # Step 5: Create ApprovalRequest if pending human review
        created_approval = None
        if execute and eval_res.decision == "REVIEW" and execution_status == "pending_approval":
            created_approval = create_approval_request(
                db,
                event=sec_event,
                action_type=action_type,
                requested_command=operation,
                arguments=args,
                working_directory=working_directory,
                requested_permissions=eval_res.requested_permissions,
                risk_score=hybrid_risk.combined_score,
                reason=eval_res.explanation,
            )

        # Step 6: Persist specialized FileAccessEvent / NetworkEvent
        if fs_eval is not None:
            db.add(
                FileAccessEvent(
                    session_id=session_obj.id if session_obj else None,
                    event_id=sec_event.id,
                    operation=action_type.replace("file_", ""),
                    requested_path=fs_eval.requested_path,
                    resolved_path=fs_eval.resolved_path,
                    workspace_root=fs_eval.workspace_root,
                    is_symlink=fs_eval.is_symlink,
                    is_traversal_attempt=fs_eval.is_traversal_attempt,
                    is_protected_file=fs_eval.is_protected_file,
                    decision=eval_res.decision,
                    reason=fs_eval.reason,
                    risk_score=hybrid_risk.combined_score,
                    timestamp=now,
                )
            )

        if net_eval is not None:
            db.add(
                NetworkEvent(
                    session_id=session_obj.id if session_obj else None,
                    event_id=sec_event.id,
                    method=method.upper(),
                    destination_url=net_eval.url,
                    domain=net_eval.domain,
                    port=net_eval.port,
                    decision=eval_res.decision,
                    category=net_eval.category,
                    reason=net_eval.reason,
                    risk_score=hybrid_risk.combined_score,
                    status_code=200 if executed else None,
                    simulated=not live_network,
                    timestamp=now,
                )
            )

        # Step 7: Persist RiskAssessment
        db.add(
            RiskAssessment(
                event_id=sec_event.id,
                session_id=session_obj.id if session_obj else None,
                action_type=action_type,
                operation_text=op_summary,
                rule_score=hybrid_risk.rule_score,
                ml_score=hybrid_risk.ml_score,
                ml_label=hybrid_risk.ml_label,
                ml_confidence=hybrid_risk.ml_confidence,
                combined_score=hybrid_risk.combined_score,
                risk_level=hybrid_risk.risk_level,
                threat_categories_json=json.dumps(hybrid_risk.threat_categories),
                factors_json=json.dumps(hybrid_risk.factors),
                explanation=hybrid_risk.explanation,
                model_used=hybrid_risk.model_used,
                created_at=now,
            )
        )

        # Step 8: Record Hash-Chained AuditLog
        audit_entry = record_audit_event(
            db,
            event_uid=event_uid,
            session_id=session_obj.id if session_obj else None,
            agent_id=agent_id,
            actor_username=actor_username,
            action_type=action_type,
            requested_operation=op_summary,
            risk_score=hybrid_risk.combined_score,
            security_decision=eval_res.decision,
            policy_matched=eval_res.matched_policy_name,
            explanation=hybrid_risk.explanation,
            execution_status=execution_status,
            timestamp=now,
        )

        # Step 9: Update session counters
        self._update_session_counters(session_obj, eval_res.decision, hybrid_risk.combined_score)
        db.commit()
        db.refresh(sec_event)

        # Step 10: Live WebSocket Broadcast
        ws_payload = {
            "event_uid": sec_event.event_uid,
            "action_type": sec_event.action_type,
            "target_operation": sec_event.target_operation,
            "decision": sec_event.decision,
            "risk_score": sec_event.risk_score,
            "risk_level": sec_event.risk_level,
            "threat_category": sec_event.threat_category,
            "execution_status": sec_event.execution_status,
            "execution_mode": sec_event.execution_mode,
            "matched_policy": sec_event.matched_policy_name,
            "timestamp": sec_event.timestamp.isoformat(),
        }
        broadcaster.broadcast_sync("security_event", ws_payload)

        return {
            "event": sec_event,
            "evaluation": eval_res,
            "risk": hybrid_risk,
            "approval_request": created_approval,
            "audit_entry": audit_entry,
            "executed": executed,
        }
