#!/usr/bin/env python3
"""
Phase 4 Validation Script
Run from the backend/ directory (with venv active):
    python3 validate_phase4.py

Tests:
  - Structured Logging setup and JSON output validation.
  - Prometheus metrics definitions, server boot mock, and observation recording.
"""

import io
import json
import logging
import sys
import time
from pathlib import Path

# Add core directory to sys.path
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)


def test_structured_logging():
    """Verify that JSONFormatter structures logs correctly, captures extra fields, and prints JSON."""
    from utils.logging_utils import setup_logging

    # Capture stdout
    old_stdout = sys.stdout
    sys.stdout = buffer = io.StringIO()

    try:
        # Setup JSON logging
        setup_logging(level="INFO", log_format="json")
        logger = logging.getLogger("test-sentinel-logger")

        # Log a test statement with extra payload fields
        logger.info(
            "Test logging event occurred",
            extra={
                "action": "BLOCK",
                "risk_level": "HIGH",
                "final_risk": 0.875,
                "agent": "test-agent",
            }
        )
    finally:
        # Restore stdout
        sys.stdout = old_stdout

    # Get log string
    log_output = buffer.getvalue().strip()
    print("Logged output captured:")
    print(log_output)

    # Validate JSON structure
    try:
        log_json = json.loads(log_output)
    except json.JSONDecodeError as e:
        raise AssertionError(f"Log output is not valid JSON: {e}")

    # Assert expected keys exist
    assert log_json["level"] == "INFO", "Level mismatch"
    assert log_json["logger"] == "test-sentinel-logger", "Logger name mismatch"
    assert log_json["message"] == "Test logging event occurred", "Message mismatch"
    assert log_json["action"] == "BLOCK", "Extra fields ('action') not mapped to root"
    assert log_json["risk_level"] == "HIGH", "Extra fields ('risk_level') not mapped to root"
    assert log_json["final_risk"] == 0.875, "Extra fields ('final_risk') not mapped to root"
    assert log_json["agent"] == "test-agent", "Extra fields ('agent') not mapped to root"
    assert "timestamp" in log_json, "Timestamp missing"

    print("  ✅ JSON Formatter works and maps extra variables to root")


def test_prometheus_metrics():
    """Verify that Prometheus metrics are populated without errors when recording verdicts."""
    from metrics.prometheus import record_verdict_metrics
    from models.verdict import SecurityVerdict, AIRiskBreakdown
    from prometheus_client import REGISTRY

    # Create dummy verdict
    verdict = SecurityVerdict(
        event_id="test-prometheus-id-999",
        final_risk=0.85,
        risk_level="HIGH",
        access_risk=0.75,
        ai_risk=0.9,
        ai_breakdown=AIRiskBreakdown(
            prompt_risk=0.8, context_risk=0.9, output_risk=0.5, behavior_risk=0.95, keyword_risk=0.1
        ),
        action="BLOCK",
        triggered_rule="block_exfiltration_behavior",
        explanations=["Suspicious data access pattern correlated with exfiltration bytes ratio"],
        agent_name="financial-rag-agent",
        namespace="compliance-prod",
    )

    # Record metrics
    record_verdict_metrics(verdict, latency_seconds=0.042)

    # Check metrics existence in Prometheus registry
    m_events_total = REGISTRY.get_sample_value("sentinel_events_total", {"action": "BLOCK", "risk_level": "HIGH"})
    m_policy_decisions = REGISTRY.get_sample_value("sentinel_policy_decisions_total", {"action": "BLOCK", "rule": "block_exfiltration_behavior"})
    m_blocked_events = REGISTRY.get_sample_value("sentinel_blocked_events_total", {"rule": "block_exfiltration_behavior", "agent_name": "financial-rag-agent"})
    m_exfil_total = REGISTRY.get_sample_value("sentinel_exfiltration_detected_total", {"namespace": "compliance-prod", "agent_name": "financial-rag-agent"})

    assert m_events_total == 1.0, f"Expected 1.0, got {m_events_total}"
    assert m_policy_decisions == 1.0, f"Expected 1.0, got {m_policy_decisions}"
    assert m_blocked_events == 1.0, f"Expected 1.0, got {m_blocked_events}"
    assert m_exfil_total == 1.0, f"Expected 1.0, got {m_exfil_total}"

    print("  ✅ Prometheus metrics correctly registered and populated on record_verdict_metrics call")


if __name__ == "__main__":
    print("\n═══ Phase 4 Validation ═══\n")

    print("1. Structured JSON Logging:")
    test_structured_logging()

    print("\n2. Prometheus Metrics & Exporter:")
    test_prometheus_metrics()

    print("\n═══════════════════════════════════════")
    print("  Phase 4 — All validations passed ✅")
    print("═══════════════════════════════════════\n")
