"""
Sentinel — Prometheus Metrics Exporter

Defines and exposes Prometheus metrics for the AI Runtime Security Platform.
Runs a background HTTP server on the configured port (default: 8000).
"""

from __future__ import annotations

import logging
from prometheus_client import Counter, Histogram, start_http_server

from config.settings import Settings
from models.verdict import SecurityVerdict

logger = logging.getLogger(__name__)

# ── Metric Definitions ──────────────────────────────────────────────

# Counters
events_total = Counter(
    "sentinel_events_total",
    "Total number of security events processed",
    ["action", "risk_level"]
)

policy_decisions = Counter(
    "sentinel_policy_decisions",
    "Total policy decisions by action and rules triggered",
    ["action", "rule"]
)

blocked_events_total = Counter(
    "sentinel_blocked_events_total",
    "Total number of blocked security events",
    ["rule", "agent_name"]
)

exfiltration_detected_total = Counter(
    "sentinel_exfiltration_detected_total",
    "Total detected exfiltration events",
    ["namespace", "agent_name"]
)

egress_unapproved_total = Counter(
    "sentinel_egress_unapproved_total",
    "Total agent destinations not on the egress allowlist (watch-only)",
    ["agent"]
)

# Cap on distinct agent label values for egress metrics. The agent name is
# client-controlled, so unbounded names would grow Prometheus series without limit.
MAX_EGRESS_AGENT_LABELS = 100
_egress_agent_labels: set[str] = set()

# Histograms (Risk score distributions)
final_risk = Histogram(
    "sentinel_final_risk",
    "Distribution of combined/fused risk scores",
    ["namespace", "agent_name"],
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
)

access_risk = Histogram(
    "sentinel_access_risk",
    "Distribution of access anomaly risk scores",
    ["namespace", "agent_name"],
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
)

ai_risk = Histogram(
    "sentinel_ai_risk",
    "Distribution of composite AI risk scores",
    ["namespace", "agent_name"],
    buckets=[0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
)

# Histograms (Latency and size metrics)
processing_latency_seconds = Histogram(
    "sentinel_processing_latency_seconds",
    "Pipeline processing latency in seconds",
    buckets=[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0]
)

# ── Metrics Helper Functions ────────────────────────────────────────

def start_metrics_server(settings: Settings) -> None:
    """Start the Prometheus metrics exporter server."""
    if not settings.observability.metrics_enabled:
        logger.info("Prometheus metrics export is disabled via settings")
        return

    port = settings.observability.metrics_port
    try:
        start_http_server(port)
        logger.info("Prometheus metrics server started on port %d", port)
    except Exception as e:
        logger.error("Failed to start Prometheus metrics server on port %d: %s", port, e)


def record_verdict_metrics(verdict: SecurityVerdict, latency_seconds: float | None = None) -> None:
    """
    Record metrics for a given SecurityVerdict.
    Ensures safe fallbacks for optional context labels (agent_name, namespace).
    """
    # Safeguard label values
    agent = verdict.agent_name or "unknown"
    ns = verdict.namespace or "unknown"
    risk_lvl = verdict.risk_level or "LOW"
    action = verdict.action or "REVIEW"
    rule = verdict.triggered_rule or "default"

    # Increment main counter
    events_total.labels(action=action, risk_level=risk_lvl).inc()

    # Record policy decisions
    policy_decisions.labels(action=action, rule=rule).inc()

    # Record risk distributions
    final_risk.labels(namespace=ns, agent_name=agent).observe(verdict.final_risk)
    access_risk.labels(namespace=ns, agent_name=agent).observe(verdict.access_risk)
    ai_risk.labels(namespace=ns, agent_name=agent).observe(verdict.ai_risk)

    # Record block-specific metrics
    if action == "BLOCK":
        blocked_events_total.labels(rule=rule, agent_name=agent).inc()

    # Record exfiltration indicators (e.g., block_exfiltration_behavior triggered)
    if rule == "block_exfiltration_behavior":
        exfiltration_detected_total.labels(namespace=ns, agent_name=agent).inc()

    # Record pipeline latency if provided
    if latency_seconds is not None:
        processing_latency_seconds.observe(latency_seconds)


def record_egress_unapproved(agent_name: str | None) -> None:
    """
    Increment sentinel_egress_unapproved_total for one unapproved destination.
    The first MAX_EGRESS_AGENT_LABELS distinct agent names keep their own label;
    later names are recorded under "other". Empty or missing names become "unknown".
    """
    if not agent_name:
        label = "unknown"
    elif agent_name in _egress_agent_labels:
        label = agent_name
    elif len(_egress_agent_labels) < MAX_EGRESS_AGENT_LABELS:
        _egress_agent_labels.add(agent_name)
        label = agent_name
    else:
        label = "other"
    egress_unapproved_total.labels(agent=label).inc()
