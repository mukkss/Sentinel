"""
Sentinel SecurityVerdict — the output of the security pipeline.

After a SecurityEvent passes through Access Engine → AI Risk Engine →
Fusion Engine → Policy Engine, the result is captured as a SecurityVerdict.
This is what gets exported to metrics, logs, and alerting systems.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


@dataclass
class AIRiskBreakdown:
    """Detailed breakdown of the AI risk sub-scores."""
    prompt_risk: float = 0.0
    context_risk: float = 0.0
    output_risk: float = 0.0
    behavior_risk: float = 0.0
    keyword_risk: float = 0.0

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


@dataclass
class SecurityVerdict:
    """
    Complete decision output from the security pipeline.
    Contains all computed scores, the policy action, and human-readable
    explanations for why the action was taken.
    """

    # ── Event Reference ─────────────────────────────────────────────
    event_id: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ── Risk Scores ─────────────────────────────────────────────────
    final_risk: float = 0.0         # 0.0 - 1.0 fused score
    risk_level: str = "LOW"         # LOW / MEDIUM / HIGH
    access_risk: float = 0.0       # Isolation Forest anomaly score
    ai_risk: float = 0.0           # Weighted AI risk composite
    ai_breakdown: AIRiskBreakdown = field(default_factory=AIRiskBreakdown)

    # ── Policy Decision ─────────────────────────────────────────────
    action: str = "REVIEW"          # ALLOW / REVIEW / BLOCK
    triggered_rule: str = "default"

    # ── Explainability ──────────────────────────────────────────────
    explanations: list[str] = field(default_factory=list)

    # ── Context (carried from event for metrics labeling) ───────────
    agent_name: str | None = None
    namespace: str | None = None
    pod_name: str | None = None

    # ── Enforcement target ──────────────────────────────────────────
    # OS PID of the process to terminate on BLOCK. Set only from an eBPF
    # window (AI-only events have no PID). None means no kill is possible.
    target_pid: int | None = None

    @property
    def is_blocked(self) -> bool:
        return self.action == "BLOCK"

    @property
    def is_safe(self) -> bool:
        return self.action == "ALLOW"

    @property
    def needs_review(self) -> bool:
        return self.action == "REVIEW"

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dictionary for JSON/logging."""
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d

    def to_log_entry(self) -> dict[str, Any]:
        """
        Compact representation suitable for structured logging.
        Omits verbose breakdown unless the event is blocked.
        """
        entry: dict[str, Any] = {
            "event": "security_verdict",
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "action": self.action,
            "final_risk": round(self.final_risk, 4),
            "risk_level": self.risk_level,
            "rule": self.triggered_rule,
        }

        if self.agent_name:
            entry["agent"] = self.agent_name
        if self.namespace:
            entry["namespace"] = self.namespace
        if self.pod_name:
            entry["pod"] = self.pod_name

        # Include detailed breakdown for BLOCK/REVIEW actions
        if self.action != "ALLOW":
            entry["access_risk"] = round(self.access_risk, 4)
            entry["ai_risk"] = round(self.ai_risk, 4)
            entry["ai_breakdown"] = {
                k: round(v, 4) for k, v in self.ai_breakdown.to_dict().items()
            }
            entry["explanations"] = self.explanations

        return entry
