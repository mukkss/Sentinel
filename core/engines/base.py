"""
Sentinel — Engine Base Protocols (Plugin/Extension Architecture)

Defines abstract interfaces for all pipeline components. These protocols
enable the platform to be extended with custom implementations without
modifying the core pipeline:

  - BaseAccessEngine:       Computes eBPF / behavioral anomaly risk
  - BaseAIRiskEngine:       Computes semantic AI risk from prompts
  - BaseFusionEngine:       Fuses multiple risk signals
  - BasePolicyProvider:     Evaluates policy rules
  - BaseEnforcementProvider: Executes enforcement actions
  - BaseTelemetryCollector:  Collects telemetry from AI frameworks

Usage (registering a custom engine):

    from engines.base import BaseAccessEngine

    class FalcoAccessEngine(BaseAccessEngine):
        def compute_risk(self, event: SecurityEvent) -> float:
            # Custom Falco-based anomaly detection
            ...

    # Register in pipeline:
    pipeline = SecurityPipeline(settings)
    pipeline.register_access_engine(FalcoAccessEngine(settings))

Future Extension Points:
  - OPA (Open Policy Agent) policy provider
  - Falco-based access anomaly detection
  - Custom ML models (ONNX, TFLite, etc.)
  - Webhook-based enforcement providers
  - OpenTelemetry-compatible telemetry collectors
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from config.settings import Settings
from models.events import SecurityEvent
from models.verdict import SecurityVerdict


# ─────────────────────────────────────────────────────────────────────
# Access Engine Protocol
# ─────────────────────────────────────────────────────────────────────

class BaseAccessEngine(ABC):
    """
    Computes access risk from eBPF or behavioral telemetry.

    Default implementation: Isolation Forest anomaly model (AccessEngine).
    Extension: Falco rule engine, custom ML models, etc.
    """

    @abstractmethod
    def __init__(self, settings: Settings) -> None:
        ...

    @abstractmethod
    def compute_risk(self, event: SecurityEvent) -> float:
        """
        Compute access anomaly risk score from the SecurityEvent.

        Args:
            event: SecurityEvent containing eBPF telemetry fields.

        Returns:
            float in [0.0, 1.0] where 1.0 = highly anomalous.
        """
        ...


# ─────────────────────────────────────────────────────────────────────
# AI Risk Engine Protocol
# ─────────────────────────────────────────────────────────────────────

class BaseAIRiskEngine(ABC):
    """
    Computes semantic AI risk from prompts, context, and outputs.

    Default implementation: Sentence Transformer + 5-signal composite
                           (AIRiskEngine).
    Extension: OpenAI moderation API, custom classifier, etc.
    """

    @abstractmethod
    def __init__(self, settings: Settings) -> None:
        ...

    @abstractmethod
    def compute_risk(self, event: SecurityEvent) -> Any:
        """
        Compute AI risk from the SecurityEvent.

        Args:
            event: SecurityEvent containing prompt, context, output fields.

        Returns:
            AIRiskResult or compatible object with .ai_risk and .breakdown attrs.
        """
        ...


# ─────────────────────────────────────────────────────────────────────
# Fusion Engine Protocol
# ─────────────────────────────────────────────────────────────────────

class BaseFusionEngine(ABC):
    """
    Fuses multiple risk signals into a unified risk score.

    Default implementation: Weighted combination with correlation
                           escalation (FusionEngine).
    Extension: Bayesian fusion, neural ensemble, etc.
    """

    @abstractmethod
    def __init__(self, settings: Settings) -> None:
        ...

    @abstractmethod
    def compute(self, event: SecurityEvent, access_risk: float, ai_result: Any) -> Any:
        """
        Compute fused risk score from individual engine outputs.

        Returns:
            FusionResult or compatible object with .final_score,
            .risk_level, and .explanations attrs.
        """
        ...


# ─────────────────────────────────────────────────────────────────────
# Policy Provider Protocol
# ─────────────────────────────────────────────────────────────────────

class BasePolicyProvider(ABC):
    """
    Evaluates security policy rules against computed risk scores.

    Default implementation: YAML rule evaluator (PolicyEngine).
    Extension: OPA (Open Policy Agent), Cedar, Casbin, etc.
    """

    @abstractmethod
    def __init__(self, settings: Settings) -> None:
        ...

    @abstractmethod
    def evaluate(self, scores: dict[str, float]) -> Any:
        """
        Evaluate policy rules against risk scores.

        Args:
            scores: Dict of named risk scores (access_risk, ai_risk, etc.)

        Returns:
            PolicyResult or compatible object with .action and .rule attrs.
        """
        ...


# ─────────────────────────────────────────────────────────────────────
# Enforcement Provider Protocol
# ─────────────────────────────────────────────────────────────────────

class BaseEnforcementProvider(ABC):
    """
    Executes enforcement actions based on SecurityVerdicts.

    Default implementation: OS process termination + K8s pod isolation
                           (EnforcementEngine).
    Extension: Istio sidecar injection, Slack alerts, PagerDuty, etc.
    """

    @abstractmethod
    def __init__(self, settings: Settings) -> None:
        ...

    @abstractmethod
    def enforce(self, verdict: SecurityVerdict) -> Any:
        """
        Execute enforcement actions for the given verdict.

        Returns:
            EnforcementResult or compatible object.
        """
        ...


# ─────────────────────────────────────────────────────────────────────
# Telemetry Collector Protocol
# ─────────────────────────────────────────────────────────────────────

class BaseTelemetryCollector(ABC):
    """
    Collects and buffers telemetry events from AI frameworks.

    Default implementation: HTTP receiver (TelemetryReceiver).
    Extension: gRPC collector, Unix socket reader, NATS subscriber,
              Redis Streams consumer, OpenTelemetry receiver, etc.
    """

    @abstractmethod
    def __init__(self, settings: Settings) -> None:
        ...

    @abstractmethod
    def start(self) -> None:
        """Start the collector (may spawn background threads)."""
        ...

    @abstractmethod
    def stop(self) -> None:
        """Gracefully stop the collector."""
        ...

    @abstractmethod
    def get_event(self, timeout: float = 0.1) -> Any:
        """
        Dequeue the next telemetry event.

        Returns:
            TelemetryEvent or None if no event available within timeout.
        """
        ...
