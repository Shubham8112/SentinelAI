"""Hybrid AI/ML risk assessment engine combining deterministic rules and Scikit-learn."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from app.ai.dataset import LABELED_SECURITY_DATASET
from app.firewall.policy_engine import score_to_risk_level


LABEL_TO_SCORE = {
    "safe": 12,
    "review": 52,
    "high_risk": 90,
}


@dataclass
class HybridRiskResult:
    rule_score: int
    ml_score: int
    ml_label: str
    ml_confidence: float
    combined_score: int
    risk_level: str
    threat_categories: List[str]
    factors: List[str]
    explanation: str
    top_ml_tokens: List[Dict[str, Any]] = field(default_factory=list)
    model_used: str = "hybrid-rules+tfidf-logreg-v1"


class RiskEngine:
    """
    Explainable risk engine using deterministic security rules as the primary baseline
    and a Scikit-learn TF-IDF + LogisticRegression classifier as an advisory signal.
    """

    def __init__(self):
        self.dataset_size = len(LABELED_SECURITY_DATASET)
        self.pipeline: Pipeline = Pipeline(
            [
                ("tfidf", TfidfVectorizer(ngram_range=(1, 2), lowercase=True, token_pattern=r"(?u)\b[\w./:-]+\b")),
                ("clf", LogisticRegression(max_iter=1000, random_state=42)),
            ]
        )
        self.eval_accuracy: Optional[float] = None
        self.eval_test_size: int = 0
        self.classes_: List[str] = []
        self._train()

    def _train(self) -> None:
        texts = [item[0] for item in LABELED_SECURITY_DATASET]
        labels = [item[1] for item in LABELED_SECURITY_DATASET]

        # Honest stratified holdout evaluation on the documented dataset
        x_train, x_test, y_train, y_test = train_test_split(
            texts, labels, test_size=0.25, random_state=42, stratify=labels
        )
        self.pipeline.fit(x_train, y_train)
        preds = self.pipeline.predict(x_test)
        self.eval_accuracy = round(float(accuracy_score(y_test, preds)), 4)
        self.eval_test_size = len(x_test)

        # Fit final model on full documented dataset for inference
        self.pipeline.fit(texts, labels)
        self.classes_ = list(self.pipeline.named_steps["clf"].classes_)

    def get_model_metrics(self) -> Dict[str, Any]:
        return {
            "model_name": "TF-IDF + LogisticRegression (Advisory)",
            "dataset_samples": self.dataset_size,
            "holdout_test_samples": self.eval_test_size,
            "holdout_accuracy": self.eval_accuracy,
            "classes": self.classes_,
            "note": (
                "Accuracy is measured on a 25% stratified split of the documented 65-sample "
                "synthetic security dataset. The ML classifier is advisory only and never "
                "overrides deterministic security blocks."
            ),
        }

    def _explain_ml_tokens(self, text: str, predicted_label: str) -> List[Dict[str, Any]]:
        vec: TfidfVectorizer = self.pipeline.named_steps["tfidf"]
        clf: LogisticRegression = self.pipeline.named_steps["clf"]
        x_vec = vec.transform([text])
        feature_names = vec.get_feature_names_out()
        class_idx = list(clf.classes_).index(predicted_label)
        coefs = clf.coef_[class_idx]

        nonzero = x_vec.nonzero()[1]
        contributions = []
        for idx in nonzero:
            weight = float(x_vec[0, idx] * coefs[idx])
            contributions.append({"token": str(feature_names[idx]), "weight": round(weight, 4)})
        contributions.sort(key=lambda c: abs(c["weight"]), reverse=True)
        return contributions[:5]

    def assess(
        self,
        *,
        action_type: str,
        operation_text: str,
        rule_score: int,
        rule_decision: str,
        threat_category: str,
        rule_factors: List[str],
        rule_explanation: str,
    ) -> HybridRiskResult:
        """Combine deterministic baseline score with advisory ML probability."""
        query_text = f"{action_type} {operation_text}".strip()
        probs = self.pipeline.predict_proba([query_text])[0]
        classes = list(self.pipeline.named_steps["clf"].classes_)
        best_idx = int(np.argmax(probs))
        ml_label = str(classes[best_idx])
        ml_conf = round(float(probs[best_idx]), 4)

        # Expected score across class probabilities
        expected_ml_score = sum(float(p) * LABEL_TO_SCORE.get(str(c), 50) for p, c in zip(probs, classes))
        ml_score = max(0, min(100, int(round(expected_ml_score))))

        # Rule baseline always dominates for BLOCK decisions; ML can raise caution on ambiguous ops
        if rule_decision == "BLOCK":
            combined = max(rule_score, int(round(0.8 * rule_score + 0.2 * ml_score)))
        else:
            combined = int(round(0.7 * rule_score + 0.3 * ml_score))
        combined = max(0, min(100, combined))

        top_tokens = self._explain_ml_tokens(query_text, ml_label)
        token_summary = ", ".join(f"'{t['token']}' ({t['weight']:+.2f})" for t in top_tokens[:3])
        factors = list(rule_factors)
        if token_summary:
            factors.append(f"ML advisory '{ml_label}' ({ml_conf*100:.1f}% conf) weighted tokens: {token_summary}")

        categories = [threat_category] if threat_category and threat_category != "none" else []
        explanation = (
            f"{rule_explanation} "
            f"[Risk Engine: Rule={rule_score}/100, ML Advisory={ml_score}/100 ({ml_label}, {ml_conf*100:.0f}% confidence), "
            f"Combined={combined}/100 ({score_to_risk_level(combined).upper()})]"
        )

        return HybridRiskResult(
            rule_score=rule_score,
            ml_score=ml_score,
            ml_label=ml_label,
            ml_confidence=ml_conf,
            combined_score=combined,
            risk_level=score_to_risk_level(combined),
            threat_categories=categories,
            factors=factors,
            explanation=explanation,
            top_ml_tokens=top_tokens,
        )


# Shared singleton instance
risk_engine = RiskEngine()
