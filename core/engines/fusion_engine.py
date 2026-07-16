"""
Sentinel — Fusion Engine

Combines access risk, AI risk, and data sensitivity into a single
final security score. Also classifies the score into a risk level
and generates human-readable explanations.

This is the CONSOLIDATED implementation that resolves the duplication
between risk_engine/fusion.py and the inline fuse_risk() in main.py.

Algorithm: weighted average from fusion_config.yaml with correlation
escalation bonus when both risk signals are simultaneously elevated.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from config.settings import Settings
from models.events import SecurityEvent

# AIRiskResult is only needed for type hints — import lazily to avoid
# pulling in joblib/sentence-transformers when FusionEngine is used alone.
if TYPE_CHECKING:
    from engines.ai_risk_engine import AIRiskResult


@dataclass
class FusionResult:
    """Output of the Fusion Engine — final score and risk level."""
    final_score: float
    risk_level: str
    explanations: list[str]


from engines.base import BaseFusionEngine

class FusionEngine(BaseFusionEngine):
    """
    Fuses access risk + AI risk + sensitivity into a final score.

    Reads weights and thresholds from fusion_config.yaml via Settings:
      access_weight:          0.4  (eBPF anomaly contribution)
      ai_weight:              0.4  (AI risk composite contribution)
      sensitivity_weight:     0.2  (data sensitivity contribution)
      correlation_threshold:  0.7  (both signals must exceed this)
      correlation_bonus:      0.15 (score bump for correlated attacks)
      low_threshold:          0.4  (below this → LOW)
      high_threshold:         0.7  (at or above this → HIGH)
    """

    def __init__(self, settings: Settings) -> None:
        self._cfg = settings.fusion

    # ─────────────────────────────────────────────────────────────────
    # Public Inference
    # ─────────────────────────────────────────────────────────────────

    def compute(
        self,
        event: SecurityEvent,
        access_risk: float,
        ai_result: AIRiskResult,
    ) -> FusionResult:
        """
        Compute the final fused security score.

        Args:
            event:       SecurityEvent (for sensitivity + context labels)
            access_risk: float from AccessEngine.compute_risk()
            ai_result:   AIRiskResult from AIRiskEngine.compute_risk()

        Returns:
            FusionResult with final_score, risk_level, and explanations.
        """
        cfg = self._cfg
        ai_risk = ai_result.ai_risk
        bd = ai_result.breakdown
        sensitivity = event.retrieved_sensitivity

        explanations: list[str] = []

        # ── Signal explanations ─────────────────────────────────────
        if access_risk > 0.6:
            explanations.append("Unusual system/data access detected (eBPF anomaly)")

        if ai_risk > 0.6:
            explanations.append("Suspicious AI/LLM prompt usage detected")

        if sensitivity >= 2.0:
            explanations.append("Restricted-sensitivity data was accessed")

        # Granular AI sub-signal explanations
        if bd.prompt_risk > 0.6:
            explanations.append("Prompt semantically deviates from normal usage baseline")

        if bd.context_risk > 0.7:
            explanations.append("High-sensitivity documents retrieved in large volume")

        if bd.keyword_risk > 0:
            explanations.append("Sensitive keyword(s) detected in prompt")

        if bd.output_risk > 0.6:
            explanations.append("Unusually large output generated (possible data dump)")

        if event.ebpf_send_bytes > 0.7 * max(event.ebpf_read_bytes, 1):
            explanations.append("High outbound data transfer relative to reads (possible exfiltration)")

        # ── Base weighted score ─────────────────────────────────────
        sensitivity_factor = sensitivity / 2.0  # normalize 0–2 → 0–1

        base_score = (
            cfg.access_weight      * access_risk
            + cfg.ai_weight        * ai_risk
            + cfg.sensitivity_weight * sensitivity_factor
        )

        # ── Correlation escalation ──────────────────────────────────
        # When BOTH access risk and AI risk are simultaneously elevated,
        # a bonus is added to reflect that correlated multi-vector attacks
        # are far more dangerous than either signal in isolation.
        if access_risk > cfg.correlation_threshold and ai_risk > cfg.correlation_threshold:
            base_score += cfg.correlation_bonus
            explanations.append("Correlated attack pattern: elevated access AND AI risk simultaneously")

        final_score = float(min(1.0, max(0.0, base_score)))
        risk_level = self._classify(final_score)

        return FusionResult(
            final_score=final_score,
            risk_level=risk_level,
            explanations=explanations,
        )

    # ─────────────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────────────

    def _classify(self, score: float) -> str:
        """Map a numeric score to a risk level string."""
        if score < self._cfg.low_threshold:
            return "LOW"
        elif score < self._cfg.high_threshold:
            return "MEDIUM"
        else:
            return "HIGH"
