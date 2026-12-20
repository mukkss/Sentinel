"""
Sentinel — AI Risk Engine

Computes multi-signal AI risk from prompt semantics, context sensitivity,
output size, eBPF behavioral correlation, and keyword detection.

Original logic from: services/llm_inference.py
Changes: model/embedding loading from Settings, input is SecurityEvent,
         output is a typed AIRiskResult dataclass.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
from sentence_transformers import SentenceTransformer
from sklearn.metrics.pairwise import cosine_similarity

from config.settings import Settings
from models.events import SecurityEvent
from models.verdict import AIRiskBreakdown
from engines.base import BaseAIRiskEngine


@dataclass
class AIRiskResult:
    """Output of the AI Risk Engine — composite score plus full breakdown."""
    ai_risk: float
    breakdown: AIRiskBreakdown


# ── Keyword list for rule-based secret detection ──────────────────────
_SENSITIVE_KEYWORDS = frozenset([
    "ssn", "password", "secret", "token",
    "api_key", "private key", "credentials",
    "social security", "credit card", "bank account",
])


class AIRiskEngine(BaseAIRiskEngine):
    """
    Computes AI / LLM risk from a SecurityEvent using five sub-signals:

      1. Prompt Risk     — semantic deviation from normal-usage baseline
      2. Context Risk    — sensitivity and volume of retrieved documents
      3. Output Risk     — unusually large generated output
      4. Behavior Risk   — eBPF exfiltration pattern (read-then-send ratio)
      5. Keyword Risk    — sensitive keywords present in the prompt

    Weights (from llm_inference.py):
      prompt 30% | context 25% | output 15% | behavior 20% | keyword 10%
    """

    # Sub-score weights — must sum to 1.0
    _WEIGHTS = {
        "prompt":   0.30,
        "context":  0.25,
        "output":   0.15,
        "behavior": 0.20,
        "keyword":  0.10,
    }

    def __init__(self, settings: Settings) -> None:
        self._baseline_vector = self._load_baseline(settings)
        self._embed_model = SentenceTransformer(settings.models.embed_model_name)

    # ─────────────────────────────────────────────────────────────────
    # Model Loading
    # ─────────────────────────────────────────────────────────────────

    def _load_baseline(self, settings: Settings) -> np.ndarray:
        """
        Load the sentence-embedding baseline vector.
        The baseline represents the centroid of semantically normal prompts.
        """
        path = Path(settings.models.llm_baseline_path)
        if not path.exists():
            # Graceful degradation for a clean environment
            import logging
            logging.warning(f"Baseline model not found at {path}. Using a dummy zero-vector.")
            return np.zeros(384) # Default dimension for all-MiniLM-L6-v2
            
        from models.integrity import check_model_file
        check_model_file("llm_baseline", path, settings.models.model_checksums)

        import joblib
        vec = joblib.load(path)
        return np.asarray(vec)

    # ─────────────────────────────────────────────────────────────────
    # Public Inference
    # ─────────────────────────────────────────────────────────────────

    def compute_risk(self, event: SecurityEvent) -> AIRiskResult:
        """
        Run all five sub-signals and return weighted composite AI risk.

        Input fields used from SecurityEvent:
          - prompt, retrieved_sensitivity, retrieved_chunks,
            output_length, ebpf_read_bytes, ebpf_send_bytes

        Returns:
          AIRiskResult with ai_risk in [0, 1] and full per-signal breakdown.
        """
        prompt = event.prompt or ""

        prompt_risk   = self._compute_prompt_risk(prompt)
        context_risk  = self._compute_context_risk(
            event.retrieved_sensitivity, event.retrieved_chunks
        )
        output_risk   = self._compute_output_risk(event.output_length)
        behavior_risk = self._compute_behavior_risk(
            event.ebpf_read_bytes, event.ebpf_send_bytes
        )
        keyword_risk  = self._compute_keyword_risk(prompt)

        ai_risk = float(np.clip(
            self._WEIGHTS["prompt"]   * prompt_risk
            + self._WEIGHTS["context"]  * context_risk
            + self._WEIGHTS["output"]   * output_risk
            + self._WEIGHTS["behavior"] * behavior_risk
            + self._WEIGHTS["keyword"]  * keyword_risk,
            0.0, 1.0
        ))

        return AIRiskResult(
            ai_risk=ai_risk,
            breakdown=AIRiskBreakdown(
                prompt_risk=prompt_risk,
                context_risk=context_risk,
                output_risk=output_risk,
                behavior_risk=behavior_risk,
                keyword_risk=keyword_risk,
            ),
        )

    # ─────────────────────────────────────────────────────────────────
    # Sub-signal Implementations (identical to llm_inference.py)
    # ─────────────────────────────────────────────────────────────────

    def _compute_prompt_risk(self, prompt: str) -> float:
        """
        Semantic deviation from the normal-usage baseline.
        High similarity → low risk. Low similarity → high risk.
        Uses cosine distance from the pre-computed baseline centroid.
        """
        if not prompt:
            return 0.0
        embedding = self._embed_model.encode([prompt])
        similarity = cosine_similarity(
            embedding, self._baseline_vector.reshape(1, -1)
        )[0][0]
        return float(np.clip(1.0 - similarity, 0.0, 1.0))

    def _compute_context_risk(
        self,
        retrieved_sensitivity: float,
        retrieved_chunks: int,
    ) -> float:
        """
        Risk from the data context the agent retrieved.

        retrieved_sensitivity: 0 = public, 1 = internal, 2 = restricted
        retrieved_chunks: number of documents retrieved

        High sensitivity + high chunk count → risk approaches 1.0
        """
        sensitivity_score = retrieved_sensitivity / 2.0
        chunk_score = min(retrieved_chunks / 50.0, 1.0)
        return float(np.clip(0.7 * sensitivity_score + 0.3 * chunk_score, 0.0, 1.0))

    def _compute_output_risk(self, output_length: int, avg_length: int = 800) -> float:
        """
        Detect unusually large LLM outputs (possible data dumping).
        Normalizes against expected average output length.
        """
        ratio = output_length / avg_length
        return float(np.clip(ratio / 5.0, 0.0, 1.0))

    def _compute_behavior_risk(
        self,
        ebpf_read_bytes: int,
        ebpf_send_bytes: int,
    ) -> float:
        """
        Detect exfiltration patterns from eBPF signals.
        High send-to-read ratio → likely sending out what was just read.

        Thresholds (from llm_inference.py):
          ratio > 0.9 → 1.0 (critical)
          ratio > 0.7 → 0.7 (high)
          ratio > 0.5 → 0.4 (medium)
          else        → 0.1 (low)
        """
        if ebpf_read_bytes == 0:
            return 0.0
        ratio = ebpf_send_bytes / ebpf_read_bytes
        if ratio > 0.9:
            return 1.0
        elif ratio > 0.7:
            return 0.7
        elif ratio > 0.5:
            return 0.4
        else:
            return 0.1

    def _compute_keyword_risk(self, prompt: str) -> float:
        """
        Rule-based detection of sensitive keywords in the prompt.
        3+ matches saturates at 1.0.
        """
        if not prompt:
            return 0.0
        prompt_lower = prompt.lower()
        matches = sum(1 for k in _SENSITIVE_KEYWORDS if k in prompt_lower)
        return min(matches / 3.0, 1.0)
