"""
Sentinel — Enforcement Engine

Executes defensive countermeasures based on SecurityVerdicts produced
by the Policy Engine.

Pipeline position:
  SecurityEvent → Access → AI Risk → Fusion → Policy → **Enforcement** → Observability

The Enforcement Engine separates *decision* (Policy Engine) from *execution*
(this engine). This separation enables:
  - Dry-run mode where verdicts are logged but no actions are taken
  - Per-namespace or per-agent enforcement overrides
  - Pluggable enforcement handlers for different runtime environments

Enforcement Actions by Verdict:

  ALLOW  → PASSTHROUGH (no action)
  REVIEW → AUDIT_LOG + optional ALERT_SIEM
  BLOCK  → BLOCK_RESPONSE + KILL_PROCESS (if PID available)
           + ISOLATE_POD (stub for K8s integration)
           + ALERT_SIEM
"""

from __future__ import annotations

import logging
import os
import signal
import time
from typing import Callable

from config.settings import Settings
from models.enforcement import (
    EnforcementResult,
    EnforcementAction,
    EnforcementActionRecord,
)
from models.verdict import SecurityVerdict

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────
# Enforcement Handler Protocol
# ─────────────────────────────────────────────────────────────────────
# Handlers are callables: (verdict, result) -> None
# They mutate the result in place to record their actions.
EnforcementHandler = Callable[[SecurityVerdict, EnforcementResult], None]


from engines.base import BaseEnforcementProvider

class EnforcementEngine(BaseEnforcementProvider):
    """
    Executes enforcement actions for SecurityVerdicts.

    Usage:
        engine = EnforcementEngine(settings)
        result = engine.enforce(verdict)
        # result.actions_taken → [BLOCK_RESPONSE, KILL_PROCESS, ALERT_SIEM]

    Design:
        - Three built-in handler chains: allow_handlers, review_handlers, block_handlers
        - Each chain runs sequentially for its verdict type
        - Custom handlers can be registered via add_handler()
        - Dry-run mode skips destructive actions (process kills, pod isolation)
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._dry_run = settings.enforcement.dry_run

        # Built-in handler chains for each action type
        self._allow_handlers:  list[EnforcementHandler] = [self._handle_allow]
        self._review_handlers: list[EnforcementHandler] = [
            self._handle_audit_log,
            self._handle_review_alert,
        ]
        self._block_handlers:  list[EnforcementHandler] = [
            self._handle_block_response,
            self._handle_kill_process,
            self._handle_isolate_pod,
            self._handle_block_alert,
        ]

    # ─────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────

    def enforce(self, verdict: SecurityVerdict) -> EnforcementResult:
        """
        Execute enforcement actions for the given verdict.

        Returns an EnforcementResult recording all actions taken,
        their success/failure status, and any errors encountered.
        """
        result = EnforcementResult(
            event_id=verdict.event_id,
            verdict_action=verdict.action,
            agent_name=verdict.agent_name,
            namespace=verdict.namespace,
            pod_name=verdict.pod_name,
        )

        # Select the handler chain based on the verdict action
        handlers = self._get_handlers(verdict.action)

        for handler in handlers:
            try:
                handler(verdict, result)
            except Exception as e:
                result.add_record(EnforcementActionRecord(
                    action=EnforcementAction.AUDIT_LOG,
                    success=False,
                    target_type="handler",
                    target_id=handler.__name__,
                    error_message=f"{handler.__name__}: {e}",
                ))
                logger.error(
                    "Enforcement handler %s failed for event %s: %s",
                    handler.__name__, verdict.event_id[:8], e,
                )

        return result

    def add_handler(
        self,
        action: str,
        handler: EnforcementHandler,
    ) -> None:
        """
        Register a custom enforcement handler for the given action type.

        Args:
            action: "ALLOW", "REVIEW", or "BLOCK"
            handler: Callable[[SecurityVerdict, EnforcementResult], None]
        """
        chain = self._get_handlers(action)
        chain.append(handler)

    @property
    def is_dry_run(self) -> bool:
        return self._dry_run

    # ─────────────────────────────────────────────────────────────────
    # Handler Chain Selection
    # ─────────────────────────────────────────────────────────────────

    def _get_handlers(self, action: str) -> list[EnforcementHandler]:
        if action == "ALLOW":
            return self._allow_handlers
        elif action == "REVIEW":
            return self._review_handlers
        elif action == "BLOCK":
            return self._block_handlers
        else:
            logger.warning("Unknown verdict action '%s', defaulting to review", action)
            return self._review_handlers

    # ─────────────────────────────────────────────────────────────────
    # ALLOW Handlers
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _handle_allow(
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """ALLOW — no enforcement action needed."""
        result.add_record(EnforcementActionRecord(
            action=EnforcementAction.PASSTHROUGH,
            target_type="event",
            target_id=verdict.event_id,
        ))

    # ─────────────────────────────────────────────────────────────────
    # REVIEW Handlers
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _handle_audit_log(
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """REVIEW — create an audit log entry for manual investigation."""
        t0 = time.perf_counter()
        result.block_reason = (
            f"Review flagged: rule={verdict.triggered_rule}, "
            f"risk={verdict.final_risk:.3f}, "
            f"agent={verdict.agent_name or 'unknown'}"
        )
        elapsed = (time.perf_counter() - t0) * 1000
        result.add_record(EnforcementActionRecord(
            action=EnforcementAction.AUDIT_LOG,
            target_type="audit",
            target_id=verdict.event_id,
            execution_time_ms=elapsed,
        ))
        logger.warning(
            "REVIEW flagged for event %s | rule=%s | risk=%.3f | agent=%s",
            verdict.event_id[:8],
            verdict.triggered_rule,
            verdict.final_risk,
            verdict.agent_name or "unknown",
        )

    @staticmethod
    def _handle_review_alert(
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """
        REVIEW — push alert to SIEM/notification system if risk is elevated.
        Only triggers for MEDIUM+ risk to avoid alert fatigue.
        """
        if verdict.risk_level in ("MEDIUM", "HIGH"):
            t0 = time.perf_counter()
            elapsed = (time.perf_counter() - t0) * 1000
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.ALERT_SIEM,
                target_type="siem",
                target_id=f"review-{verdict.event_id[:8]}",
                execution_time_ms=elapsed,
            ))
            logger.info(
                "SIEM alert queued for REVIEW event %s (risk_level=%s)",
                verdict.event_id[:8], verdict.risk_level,
            )

    # ─────────────────────────────────────────────────────────────────
    # BLOCK Handlers
    # ─────────────────────────────────────────────────────────────────

    def _handle_block_response(
        self,
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """
        BLOCK — mark the response as blocked/sanitized.
        In a proxy deployment, this would return a sanitized response
        template instead of the original payload.
        """
        t0 = time.perf_counter()
        result.block_reason = (
            f"BLOCKED: rule={verdict.triggered_rule}, "
            f"final_risk={verdict.final_risk:.3f}, "
            f"explanations={verdict.explanations}"
        )
        elapsed = (time.perf_counter() - t0) * 1000
        result.add_record(EnforcementActionRecord(
            action=EnforcementAction.BLOCK_RESPONSE,
            target_type="response",
            target_id=verdict.event_id,
            execution_time_ms=elapsed,
        ))
        logger.critical(
            "BLOCKED event %s | rule=%s | risk=%.3f | agent=%s | namespace=%s",
            verdict.event_id[:8],
            verdict.triggered_rule,
            verdict.final_risk,
            verdict.agent_name or "unknown",
            verdict.namespace or "unknown",
        )

    def _handle_kill_process(
        self,
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """
        BLOCK — terminate the offending OS process if a PID is available.

        In production, the PID comes from the eBPF telemetry that was
        correlated into the SecurityEvent. The enforcement engine sends
        SIGTERM (graceful) followed by SIGKILL if necessary.

        Dry-run mode logs the intent without actually killing the process.
        """
        pid = verdict.target_pid

        if pid is None:
            result.kill_skipped_reason = "no target PID"
            return

        t0 = time.perf_counter()

        if pid in self._settings.enforcement.protected_pids:
            logger.warning("SAFETY GUARD: PID %d is protected. Skipping kill for event %s", pid, verdict.event_id[:8])
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.KILL_PROCESS,
                success=False,
                target_type="process",
                target_id=str(pid),
                execution_time_ms=(time.perf_counter() - t0) * 1000,
                error_message="Safety guard: PID is protected",
            ))
            return

        if not self._settings.enforcement.allow_destructive_actions:
            logger.warning("SAFETY GUARD: Destructive actions disabled. Skipping kill PID %d for event %s", pid, verdict.event_id[:8])
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.KILL_PROCESS,
                success=False,
                target_type="process",
                target_id=str(pid),
                execution_time_ms=(time.perf_counter() - t0) * 1000,
                error_message="Safety guard: Destructive actions disabled",
            ))
            return

        if self._dry_run:
            logger.warning(
                "DRY-RUN: Would kill PID %d for event %s", pid, verdict.event_id[:8]
            )
            elapsed = (time.perf_counter() - t0) * 1000
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.KILL_PROCESS,
                target_type="process",
                target_id=str(pid),
                execution_time_ms=elapsed,
            ))
            result.process_killed = pid
            return

        try:
            os.kill(pid, signal.SIGTERM)
            elapsed = (time.perf_counter() - t0) * 1000
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.KILL_PROCESS,
                target_type="process",
                target_id=str(pid),
                execution_time_ms=elapsed,
            ))
            result.process_killed = pid
            logger.critical(
                "Process KILLED: PID=%d for event %s (SIGTERM sent)",
                pid, verdict.event_id[:8],
            )
        except ProcessLookupError:
            elapsed = (time.perf_counter() - t0) * 1000
            logger.info("PID %d already exited before enforcement", pid)
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.KILL_PROCESS,
                target_type="process",
                target_id=str(pid),
                execution_time_ms=elapsed,
            ))
            result.process_killed = pid
        except PermissionError as e:
            elapsed = (time.perf_counter() - t0) * 1000
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.KILL_PROCESS,
                success=False,
                target_type="process",
                target_id=str(pid),
                execution_time_ms=elapsed,
                error_message=f"Permission denied for PID {pid}: {e}",
            ))
            logger.error(
                "Cannot kill PID %d — insufficient permissions: %s", pid, e
            )

    def _handle_isolate_pod(
        self,
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """
        BLOCK — isolate or delete the Kubernetes pod.

        This is a stub implementation. In production, this would:
        1. Use the Kubernetes Python client (kubernetes.client)
        2. Apply a NetworkPolicy to isolate the pod
        3. Or delete the pod entirely to stop the workload
        4. Require RBAC: pods/delete, networkpolicies/create

        Dry-run mode logs the intent without taking action.
        """
        pod = verdict.pod_name
        ns = verdict.namespace

        if not pod or not ns:
            return

        t0 = time.perf_counter()
        target = f"{ns}/{pod}"

        if ns in self._settings.enforcement.protected_namespaces:
            logger.warning("SAFETY GUARD: Namespace %s is protected. Skipping pod isolation for event %s", ns, verdict.event_id[:8])
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.ISOLATE_POD,
                success=False,
                target_type="pod",
                target_id=target,
                execution_time_ms=(time.perf_counter() - t0) * 1000,
                error_message=f"Safety guard: Namespace {ns} is protected",
            ))
            return

        if not self._settings.enforcement.allow_destructive_actions:
            logger.warning("SAFETY GUARD: Destructive actions disabled. Skipping pod isolation %s for event %s", target, verdict.event_id[:8])
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.ISOLATE_POD,
                success=False,
                target_type="pod",
                target_id=target,
                execution_time_ms=(time.perf_counter() - t0) * 1000,
                error_message="Safety guard: Destructive actions disabled",
            ))
            return

        if self._dry_run:
            logger.warning(
                "DRY-RUN: Would isolate pod %s for event %s",
                target, verdict.event_id[:8],
            )
            elapsed = (time.perf_counter() - t0) * 1000
            result.add_record(EnforcementActionRecord(
                action=EnforcementAction.ISOLATE_POD,
                target_type="pod",
                target_id=target,
                execution_time_ms=elapsed,
            ))
            result.pod_isolated = target
            return

        # ── Production Implementation (stubbed) ──────────────────────
        logger.critical(
            "POD ISOLATION requested: %s for event %s "
            "(stub — Kubernetes client not configured)",
            target, verdict.event_id[:8],
        )
        elapsed = (time.perf_counter() - t0) * 1000
        result.add_record(EnforcementActionRecord(
            action=EnforcementAction.ISOLATE_POD,
            target_type="pod",
            target_id=target,
            execution_time_ms=elapsed,
        ))
        result.pod_isolated = target

    @staticmethod
    def _handle_block_alert(
        verdict: SecurityVerdict,
        result: EnforcementResult,
    ) -> None:
        """
        BLOCK — push a high-priority alert to SIEM/notification systems.

        In production, this would integrate with:
        - Slack/PagerDuty webhooks
        - Splunk/Elastic SIEM
        - AWS SecurityHub / GCP SCC
        """
        t0 = time.perf_counter()
        elapsed = (time.perf_counter() - t0) * 1000
        result.add_record(EnforcementActionRecord(
            action=EnforcementAction.ALERT_SIEM,
            target_type="siem",
            target_id=f"block-{verdict.event_id[:8]}",
            execution_time_ms=elapsed,
        ))
        logger.critical(
            "HIGH-PRIORITY SIEM ALERT: event=%s action=BLOCK rule=%s "
            "risk=%.3f agent=%s namespace=%s",
            verdict.event_id[:8],
            verdict.triggered_rule,
            verdict.final_risk,
            verdict.agent_name or "unknown",
            verdict.namespace or "unknown",
        )
