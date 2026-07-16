"""
Sentinel — Alert Dispatcher

Responsible for routing security verdicts and enforcement results
to external observability and notification systems (Prometheus,
Grafana, SIEM, Slack, etc.).

Pipeline position:
  Enforcement Engine → **Alert Dispatcher** → External Systems
"""

import logging
from typing import Callable

from config.settings import Settings
from models.enforcement import EnforcementResult, EnforcementAction
from models.verdict import SecurityVerdict
from pipeline.processor import PipelineResult
from metrics.prometheus import record_verdict_metrics

logger = logging.getLogger(__name__)

# A handler receives the entire PipelineResult (Verdict + Enforcement)
DispatchHandler = Callable[[PipelineResult], None]


class AlertDispatcher:
    """
    Routes pipeline results to configured notification channels.

    Usage:
        dispatcher = AlertDispatcher(settings)
        dispatcher.add_handler(slack_webhook_handler)
        dispatcher.dispatch(pipeline_result)
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._handlers: list[DispatchHandler] = [
            self._handle_prometheus_metrics,
            self._handle_structured_logging,
        ]

    def add_handler(self, handler: DispatchHandler) -> None:
        """Register a custom notification handler."""
        self._handlers.append(handler)

    def dispatch(self, result: PipelineResult, latency_ms: float = 0.0) -> None:
        """
        Send the result to all registered handlers.
        Catches and logs any handler exceptions to prevent pipeline crashes.
        """
        # Store latency on the result for Prometheus
        setattr(result, "_latency_ms", latency_ms)

        for handler in self._handlers:
            try:
                handler(result)
            except Exception as e:
                logger.error("Dispatcher handler %s failed: %s", handler.__name__, e)

    # ── Built-in Handlers ─────────────────────────────────────────────

    @staticmethod
    def _handle_prometheus_metrics(result: PipelineResult) -> None:
        """Export metrics to Prometheus."""
        latency = getattr(result, "_latency_ms", 0.0) / 1000.0  # Convert to seconds
        record_verdict_metrics(result.verdict, latency)

    @staticmethod
    def _handle_structured_logging(result: PipelineResult) -> None:
        """Log the verdict and enforcement result for JSON log collectors."""
        verdict = result.verdict
        enforcement = result.enforcement

        log_payload = verdict.to_log_entry()
        logger.info("Security verdict generated", extra=log_payload)

        if enforcement.was_enforced:
            enforcement_payload = enforcement.to_log_entry()
            logger.info("Enforcement action executed", extra=enforcement_payload)
