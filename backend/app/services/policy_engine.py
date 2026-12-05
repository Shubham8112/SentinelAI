"""Policy evaluation engine matching actions against active SecurityPolicy rules."""

from dataclasses import dataclass
import json
import re
from typing import List, Optional
from sqlalchemy.orm import Session

from app.models import SecurityPolicy


@dataclass
class PolicyMatchResult:
    decision: str  # ALLOW | REVIEW | BLOCK
    matched_policy: Optional[SecurityPolicy]
    matched_policy_name: str
    reason: str
    risk_floor: int


def _safe_json_list(raw: str) -> List[str]:
    try:
        data = json.loads(raw or "[]")
        return [str(x) for x in data] if isinstance(data, list) else []
    except Exception:
        return []


def collect_policy_lists(db: Session) -> tuple[List[str], List[str], List[str]]:
    """Collect extra protected paths, allowlisted domains, and blocklisted domains from enabled policies."""
    policies = db.query(SecurityPolicy).filter(SecurityPolicy.enabled.is_(True)).all()
    protected_paths: List[str] = []
    allowed_domains: List[str] = []
    blocked_domains: List[str] = []
    for p in policies:
        protected_paths.extend(_safe_json_list(p.protected_paths_json))
        allowed_domains.extend(_safe_json_list(p.allowed_domains_json))
        blocked_domains.extend(_safe_json_list(p.blocked_domains_json))
    return protected_paths, allowed_domains, blocked_domains


def _policy_matches_action(policy: SecurityPolicy, action_type: str, full_text: str) -> bool:
    if policy.action_type not in ("all", action_type):
        # Map file_* policies if policy_type is filesystem and action_type is all
        if not (policy.policy_type == "filesystem" and action_type.startswith("file_") and policy.action_type == "all"):
            return False

    pattern = (policy.pattern or "").strip()
    if not pattern:
        return False

    try:
        return re.search(pattern, full_text, re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in full_text.lower()


_DECISION_PRIORITY = {"BLOCK": 3, "REVIEW": 2, "ALLOW": 1}


def evaluate_policies(
    db: Session,
    *,
    action_type: str,
    target_operation: str,
    arguments: List[str],
    combined_risk_score: int,
    guard_decision: Optional[str] = None,
    guard_reason: Optional[str] = None,
) -> PolicyMatchResult:
    """Arbitrate final security decision from DB policies, guardrails, and risk score."""
    full_text = f"{target_operation} {' '.join(arguments)}".strip()
    policies = db.query(SecurityPolicy).filter(SecurityPolicy.enabled.is_(True)).all()

    matched: List[SecurityPolicy] = [
        p for p in policies if _policy_matches_action(p, action_type, full_text)
    ]

    best_policy: Optional[SecurityPolicy] = None
    if matched:
        # Highest decision priority, then highest base risk score
        matched.sort(
            key=lambda p: (_DECISION_PRIORITY.get(p.decision, 0), p.risk_score_base),
            reverse=True,
        )
        best_policy = matched[0]

    # Start with guard decision if filesystem/network guard made a determination
    final_decision = guard_decision or "ALLOW"
    reasons: List[str] = []
    risk_floor = 0

    if guard_reason and guard_decision in ("BLOCK", "REVIEW"):
        reasons.append(guard_reason)

    if best_policy:
        policy_decision = "REVIEW" if (best_policy.requires_approval and best_policy.decision == "ALLOW") else best_policy.decision
        if _DECISION_PRIORITY.get(policy_decision, 0) >= _DECISION_PRIORITY.get(final_decision, 0):
            final_decision = policy_decision
        risk_floor = best_policy.risk_score_base
        reasons.append(f"Matched policy '{best_policy.name}' ({best_policy.decision}): {best_policy.description or best_policy.pattern}")

    # Risk-score threshold enforcement (defense in depth)
    effective_risk = max(combined_risk_score, risk_floor)
    if effective_risk >= 80 and final_decision != "BLOCK":
        final_decision = "BLOCK"
        reasons.append(f"Critical risk score ({effective_risk}/100) exceeds automated block threshold (80)")
    elif effective_risk >= 45 and final_decision == "ALLOW":
        final_decision = "REVIEW"
        reasons.append(f"Elevated risk score ({effective_risk}/100) requires human-in-the-loop approval")

    if not reasons:
        if guard_reason:
            reasons.append(guard_reason)
        else:
            reasons.append("Action conforms to active security policies within safe risk thresholds")

    return PolicyMatchResult(
        decision=final_decision,
        matched_policy=best_policy,
        matched_policy_name=best_policy.name if best_policy else ("guardrail" if guard_decision in ("BLOCK", "REVIEW") else "default-baseline"),
        reason="; ".join(dict.fromkeys(reasons)),
        risk_floor=risk_floor,
    )
