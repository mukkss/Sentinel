"""
Sentinel — Security Pipeline Processor

Orchestrates the full event processing pipeline:

  SecurityEvent
       │
       ├──▶ AccessEngine       → access_risk: float
       ├──▶ AIRiskEngine       → ai_result: AIRiskResult
       ├──▶ FusionEngine       → fusion: FusionResult
       ├──▶ PolicyEngine       → policy: PolicyResult
       └──▶ EnforcementEngine  → enforcement: EnforcementResult
                │
                ▼
        SecurityVerdict + EnforcementResult

All engines are initialized once and reused across events.
Thread safety: SecurityPipeline is stateless after __init__.
               Each call to process() is independent.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from config.settings import Settings, get_settings
from engines.access_engine import AccessEngine
from engines.ai_risk_engine import AIRiskEngine
from engines.fusion_engine import FusionEngine
from engines.policy_engine import PolicyEngine
from engines.egress_monitor import EgressFinding, EgressMonitor
from engines.enforcement_engine import EnforcementEngine
from metrics.prometheus import record_egress_unapproved
from models.events import SecurityEvent
from models.enforcement import EnforcementResult
from models.verdict import SecurityVerdict


@dataclass
class PipelineResult:
    """Composite result of the full pipeline: verdict + enforcement outcome."""
    verdict: SecurityVerdict
    enforcement: EnforcementResult
    # Watch-only egress findings for this event (never affects the verdict)
    egress_findings: list[EgressFinding] = field(default_factory=list)


class SecurityPipeline:
    """
    The central processing unit of Sentinel.

    Loads all engines once at startup and routes each SecurityEvent through
    the complete risk assessment pipeline, returning a SecurityVerdict
    and an EnforcementResult.

    Usage:
        pipeline = SecurityPipeline()
        result = pipeline.process(event)
        print(result.verdict.action)       # ALLOW / REVIEW / BLOCK
        print(result.enforcement.was_enforced)  # True if action was taken
    """

    def __init__(self, settings: Settings | None = None) -> None:
        if settings is None:
            settings = get_settings()

        self._settings = settings
        self._access_engine      = AccessEngine(settings)
        self._ai_engine          = AIRiskEngine(settings)
        self._fusion_engine      = FusionEngine(settings)
        self._policy_engine      = PolicyEngine(settings)
        self._enforcement_engine = EnforcementEngine(settings)
        self._egress_monitor     = EgressMonitor(settings.egress.egress_allowlist)

    # ─────────────────────────────────────────────────────────────────
    # Pipeline Entry Point
    # ─────────────────────────────────────────────────────────────────

    def process(self, event: SecurityEvent) -> PipelineResult:
        """
        Run a SecurityEvent through the full pipeline.

        Stage 1 — Access Risk:
            Extracts eBPF feature vector and scores against the
            trained Isolation Forest anomaly model.

        Stage 2 — AI Risk:
            Evaluates five sub-signals (prompt semantics, context
            sensitivity, output size, behavioral exfiltration,
            keyword detection) into a composite AI risk score.

        Stage 3 — Fusion:
            Combines access risk + AI risk + sensitivity using
            configured weights. Applies correlation escalation if
            both risk signals are simultaneously elevated.

        Stage 4 — Policy:
            Evaluates YAML rules against all computed scores to
            produce an ALLOW / REVIEW / BLOCK decision.

        Stage 5 — Enforcement:
            Executes the decided action. BLOCK triggers process
            termination, pod isolation, and SIEM alerts. REVIEW
            creates audit logs. ALLOW passes through.

        Returns:
            PipelineResult containing the SecurityVerdict and
            the EnforcementResult recording actions taken.
        """
        t0 = time.perf_counter()

        # Watch-only egress check: flags destinations off the allowlist.
        # Never changes the verdict, action or risk score.
        egress_findings = self._check_egress(event)

        # Stage 1 — Access Risk
        access_risk = self._access_engine.compute_risk(event)

        # Stage 2 — AI Risk
        ai_result = self._ai_engine.compute_risk(event)

        # Stage 3 — Fusion
        fusion = self._fusion_engine.compute(event, access_risk, ai_result)

        # Stage 4 — Policy
        policy_scores = self._build_policy_scores(access_risk, ai_result, fusion)
        policy = self._policy_engine.evaluate(policy_scores)

        latency_ms = (time.perf_counter() - t0) * 1000

        verdict = SecurityVerdict(
            event_id=event.event_id,
            timestamp=datetime.now(timezone.utc),
            # Risk scores
            final_risk=fusion.final_score,
            risk_level=fusion.risk_level,
            access_risk=access_risk,
            ai_risk=ai_result.ai_risk,
            ai_breakdown=ai_result.breakdown,
            # Decision
            action=policy.action,
            triggered_rule=policy.rule,
            # Explainability
            explanations=fusion.explanations,
            # Context labels (for metrics/logging)
            agent_name=event.agent_name,
            namespace=event.namespace,
            pod_name=event.pod_name,
            target_pid=event.process_pid,
        )

        # Stage 5 — Enforcement
        enforcement = self._enforcement_engine.enforce(verdict)

        return PipelineResult(
            verdict=verdict,
            enforcement=enforcement,
            egress_findings=egress_findings,
        )

    # ─────────────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────────────

    def _check_egress(self, event: SecurityEvent) -> list[EgressFinding]:
        """Check each reported destination against the egress allowlist."""
        agent = event.agent_name or "unknown"
        findings: list[EgressFinding] = []
        for destination in event.destinations:
            finding = self._egress_monitor.check(
                agent_name=agent,
                destination_host=destination,
                destination_port=None,
            )
            if finding is not None:
                findings.append(finding)
                record_egress_unapproved(agent)
        return findings

    def _build_policy_scores(
        self,
        access_risk: float,
        ai_result,
        fusion,
    ) -> dict[str, float]:
        """
        Flatten all risk scores into a single dict for the policy evaluator.
        The policy engine can condition on any of these keys.
        """
        bd = ai_result.breakdown
        return {
            # eBPF-derived
            "access_risk":    access_risk,
            # AI sub-signals
            "prompt_risk":    bd.prompt_risk,
            "context_risk":   bd.context_risk,
            "output_risk":    bd.output_risk,
            "behavior_risk":  bd.behavior_risk,
            "keyword_risk":   bd.keyword_risk,
            # Composites
            "ai_risk":        ai_result.ai_risk,
            "final_risk":     fusion.final_score,
        }

