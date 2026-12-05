"""AI risk analysis, ML model metrics, and optional Ollama status APIs."""

import json
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.ai.ollama_client import ollama_client
from app.ai.risk_engine import risk_engine
from app.api.deps import get_current_user
from app.database.session import get_db
from app.firewall.policy_engine import PolicyEngine
from app.models import RiskAssessment, User
from app.schemas.api_schemas import AIAnalyzeRequest

router = APIRouter(prefix="/api/ai", tags=["AI Risk Analysis"])


@router.get("/status")
def get_ai_status(current_user: User = Depends(get_current_user)):
    """Return Ollama connection status and Scikit-learn classifier metrics."""
    return {
        "ollama": ollama_client.get_status(),
        "ml_engine": risk_engine.get_model_metrics(),
    }


@router.post("/analyze")
def analyze_action_risk(
    payload: AIAnalyzeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Perform standalone hybrid rule + ML (+ optional Ollama) risk analysis on a proposed operation."""
    engine = PolicyEngine()
    if payload.action_type.startswith("file_"):
        op = payload.action_type.replace("file_", "")
        fs_res = engine.fs_guard.evaluate_path(payload.operation, operation=op)
        rule_score = fs_res.risk_score
        rule_decision = fs_res.decision
        threat_cat = fs_res.threat_category
        factors = [fs_res.reason]
        explanation = fs_res.reason
    elif payload.action_type == "network_request":
        net_res = engine.net_guard.evaluate_request(payload.operation)
        rule_score = net_res.risk_score
        rule_decision = net_res.decision
        threat_cat = net_res.threat_category
        factors = [net_res.reason]
        explanation = net_res.reason
    else:
        cmd_res = engine.evaluate_command(payload.operation, arguments=payload.arguments, db=db)
        rule_score = cmd_res.risk_score
        rule_decision = cmd_res.decision
        threat_cat = cmd_res.threat_category
        factors = cmd_res.factors
        explanation = cmd_res.explanation

    op_text = f"{payload.operation} {' '.join(payload.arguments)}".strip()
    hybrid = risk_engine.assess(
        action_type=payload.action_type,
        operation_text=op_text,
        rule_score=rule_score,
        rule_decision=rule_decision,
        threat_category=threat_cat,
        rule_factors=factors,
        rule_explanation=explanation,
    )

    ollama_note = None
    if payload.use_ollama:
        ollama_note = ollama_client.analyze_security_context(
            f"action={payload.action_type}, operation='{op_text}', rule_decision={rule_decision}, score={hybrid.combined_score}"
        )

    return {
        "action_type": payload.action_type,
        "operation": op_text,
        "baseline_decision": rule_decision,
        "rule_score": hybrid.rule_score,
        "ml_score": hybrid.ml_score,
        "ml_label": hybrid.ml_label,
        "ml_confidence": hybrid.ml_confidence,
        "combined_score": hybrid.combined_score,
        "risk_level": hybrid.risk_level,
        "threat_categories": hybrid.threat_categories,
        "factors": hybrid.factors,
        "top_ml_tokens": hybrid.top_ml_tokens,
        "explanation": hybrid.explanation,
        "ollama_analysis": ollama_note,
        "model_used": hybrid.model_used,
    }


@router.get("/assessments")
def list_risk_assessments(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List persisted hybrid risk assessments."""
    rows = db.query(RiskAssessment).order_by(RiskAssessment.created_at.desc(), RiskAssessment.id.desc()).limit(100).all()
    return [
        {
            "id": r.id,
            "event_id": r.event_id,
            "session_id": r.session_id,
            "action_type": r.action_type,
            "operation_text": r.operation_text,
            "rule_score": r.rule_score,
            "ml_score": r.ml_score,
            "ml_label": r.ml_label,
            "ml_confidence": r.ml_confidence,
            "combined_score": r.combined_score,
            "risk_level": r.risk_level,
            "threat_categories": json.loads(r.threat_categories_json or "[]"),
            "factors": json.loads(r.factors_json or "[]"),
            "explanation": r.explanation,
            "model_used": r.model_used,
            "created_at": r.created_at,
        }
        for r in rows
    ]
