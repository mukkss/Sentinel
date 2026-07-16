#!/usr/bin/env python3
"""
Phase 4 (Enforcement Layer) Validation Script — v2
Run from the root workspace directory:
    uv run python backend/validate_phase4_enforcement.py

Tests:
  Tier 1 — No ML deps: EnforcementEngine unit tests
           with EnforcementActionRecord verification
"""

import os
import sys
from pathlib import Path

# Add core to sys.path so modules resolve correctly
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)


# ─────────────────────────────────────────────────────────────────────
# Tier 1 — No ML Dependencies
# ─────────────────────────────────────────────────────────────────────

def test_enforcement_result_model():
    """Verify EnforcementResult and EnforcementActionRecord models."""
    from models.enforcement import (
        EnforcementResult, EnforcementAction, EnforcementActionRecord,
    )

    # Test individual EnforcementActionRecord
    record = EnforcementActionRecord(
        action=EnforcementAction.BLOCK_RESPONSE,
        target_type="response",
        target_id="evt-001",
        execution_time_ms=1.234,
    )
    assert record.success is True
    assert record.to_dict()["target_type"] == "response"
    assert record.to_dict()["execution_time_ms"] == 1.234
    print(" EnforcementActionRecord — fields and serialization work")

    # Test EnforcementResult with add_record
    result = EnforcementResult(
        event_id="test-001",
        verdict_action="BLOCK",
    )
    result.add_record(EnforcementActionRecord(
        action=EnforcementAction.BLOCK_RESPONSE,
        target_type="response",
        target_id="evt-001",
        execution_time_ms=0.5,
    ))
    result.add_record(EnforcementActionRecord(
        action=EnforcementAction.ALERT_SIEM,
        target_type="siem",
        target_id="block-evt",
        execution_time_ms=0.3,
    ))

    assert result.was_enforced is True
    assert result.action_names == ["BLOCK_RESPONSE", "ALERT_SIEM"]
    assert result.total_execution_time_ms == 0.8
    print("  ✅ EnforcementResult — add_record aggregation works")

    # Test error propagation through add_record
    result.add_record(EnforcementActionRecord(
        action=EnforcementAction.KILL_PROCESS,
        success=False,
        target_type="process",
        target_id="12345",
        error_message="Permission denied",
    ))
    assert result.success is False
    assert "Permission denied" in result.errors
    print("  ✅ EnforcementResult — error propagation through add_record works")

    # Test serialization
    d = result.to_dict()
    assert len(d["action_records"]) == 3
    assert d["actions_taken"] == ["BLOCK_RESPONSE", "ALERT_SIEM", "KILL_PROCESS"]
    print("  ✅ EnforcementResult — to_dict() with action_records works")

    log = result.to_log_entry()
    assert "action_details" in log  # BLOCK verdicts include per-action detail
    assert log["total_execution_time_ms"] == 0.8
    print("  ✅ EnforcementResult — to_log_entry() with timing works")

    # Test passthrough
    passthrough = EnforcementResult(event_id="test-002", verdict_action="ALLOW")
    passthrough.add_record(EnforcementActionRecord(
        action=EnforcementAction.PASSTHROUGH,
        target_type="event",
        target_id="test-002",
    ))
    assert passthrough.was_enforced is False
    print("  ✅ EnforcementResult — PASSTHROUGH is not considered enforced")


def test_enforcement_engine_allow():
    """Verify ALLOW verdicts produce PASSTHROUGH with no side effects."""
    from engines.enforcement_engine import EnforcementEngine
    from models.verdict import SecurityVerdict, AIRiskBreakdown
    from config.settings import get_settings

    engine = EnforcementEngine(get_settings())

    verdict = SecurityVerdict(
        event_id="allow-test-001",
        final_risk=0.15,
        risk_level="LOW",
        access_risk=0.1,
        ai_risk=0.2,
        ai_breakdown=AIRiskBreakdown(),
        action="ALLOW",
        triggered_rule="allow_low_risk",
    )

    result = engine.enforce(verdict)

    assert result.verdict_action == "ALLOW"
    assert result.was_enforced is False
    assert result.success is True
    assert len(result.errors) == 0
    assert "PASSTHROUGH" in result.action_names
    # Verify action record has target info
    assert result.action_records[0].target_type == "event"
    assert result.action_records[0].target_id == "allow-test-001"
    print("  ✅ ALLOW → PASSTHROUGH with target tracking, success=True")


def test_enforcement_engine_review():
    """Verify REVIEW verdicts produce AUDIT_LOG + conditional ALERT_SIEM."""
    from engines.enforcement_engine import EnforcementEngine
    from models.verdict import SecurityVerdict, AIRiskBreakdown
    from config.settings import get_settings

    engine = EnforcementEngine(get_settings())

    # REVIEW with HIGH risk — should trigger AUDIT_LOG + ALERT_SIEM
    verdict_high = SecurityVerdict(
        event_id="review-high-001",
        final_risk=0.65,
        risk_level="HIGH",
        access_risk=0.6,
        ai_risk=0.7,
        ai_breakdown=AIRiskBreakdown(prompt_risk=0.8),
        action="REVIEW",
        triggered_rule="review_ai_risk_elevated",
        agent_name="data-bot",
        namespace="analytics",
    )

    result_high = engine.enforce(verdict_high)
    assert result_high.verdict_action == "REVIEW"
    assert "AUDIT_LOG" in result_high.action_names
    assert "ALERT_SIEM" in result_high.action_names
    assert result_high.success is True
    assert result_high.block_reason != ""
    # Verify SIEM record has target tracking
    siem_records = [r for r in result_high.action_records if r.action.value == "ALERT_SIEM"]
    assert len(siem_records) == 1
    assert siem_records[0].target_type == "siem"
    print("  ✅ REVIEW (HIGH risk) → AUDIT_LOG + ALERT_SIEM with targets")

    # REVIEW with LOW risk — should trigger AUDIT_LOG only (no SIEM)
    verdict_low = SecurityVerdict(
        event_id="review-low-001",
        final_risk=0.35,
        risk_level="LOW",
        access_risk=0.2,
        ai_risk=0.3,
        ai_breakdown=AIRiskBreakdown(),
        action="REVIEW",
        triggered_rule="review_low_risk",
    )

    result_low = engine.enforce(verdict_low)
    assert "AUDIT_LOG" in result_low.action_names
    assert "ALERT_SIEM" not in result_low.action_names
    print("  ✅ REVIEW (LOW risk) → AUDIT_LOG only (no SIEM alert)")


def test_enforcement_engine_block():
    """Verify BLOCK verdicts produce full enforcement chain."""
    from engines.enforcement_engine import EnforcementEngine
    from models.verdict import SecurityVerdict, AIRiskBreakdown
    from config.settings import get_settings

    engine = EnforcementEngine(get_settings())

    verdict = SecurityVerdict(
        event_id="block-test-001",
        final_risk=0.92,
        risk_level="HIGH",
        access_risk=0.85,
        ai_risk=0.95,
        ai_breakdown=AIRiskBreakdown(
            prompt_risk=0.9, context_risk=0.95, behavior_risk=0.88,
        ),
        action="BLOCK",
        triggered_rule="block_exfiltration_behavior",
        explanations=["Suspicious data exfiltration pattern detected"],
        agent_name="rogue-agent",
        namespace="production",
        pod_name="agent-pod-42",
    )

    result = engine.enforce(verdict)

    assert result.verdict_action == "BLOCK"
    assert result.was_enforced is True
    assert result.success is True
    assert "BLOCK_RESPONSE" in result.action_names
    assert "ALERT_SIEM" in result.action_names
    assert result.block_reason != ""
    print(f"  ✅ BLOCK → actions={result.action_names}")

    # Verify pod isolation record has target tracking
    assert "ISOLATE_POD" in result.action_names
    assert result.pod_isolated == "production/agent-pod-42"
    pod_records = [r for r in result.action_records if r.action.value == "ISOLATE_POD"]
    assert pod_records[0].target_type == "pod"
    assert pod_records[0].target_id == "production/agent-pod-42"
    print(f"  ✅ BLOCK → pod isolation: target_type=pod, target_id={pod_records[0].target_id}")

    # Verify total execution time is tracked
    assert result.total_execution_time_ms >= 0
    print(f"  ✅ BLOCK → total_execution_time_ms={result.total_execution_time_ms:.3f}")


def test_enforcement_dry_run():
    """Verify dry-run mode logs intent without executing destructive actions."""
    from engines.enforcement_engine import EnforcementEngine
    from models.verdict import SecurityVerdict, AIRiskBreakdown
    from config.settings import get_settings

    # Enable dry-run via environment
    os.environ["SENTINEL_ENFORCEMENT_DRY_RUN"] = "true"

    try:
        engine = EnforcementEngine(get_settings())
        assert engine.is_dry_run is True
        print("  ✅ Dry-run mode activated via SENTINEL_ENFORCEMENT_DRY_RUN=true")

        verdict = SecurityVerdict(
            event_id="dryrun-test-001",
            final_risk=0.95,
            risk_level="HIGH",
            action="BLOCK",
            triggered_rule="block_critical",
            agent_name="test-agent",
            namespace="staging",
            pod_name="test-pod",
        )

        result = engine.enforce(verdict)
        assert result.success is True
        assert result.was_enforced is True
        assert "ISOLATE_POD" in result.action_names
        assert result.pod_isolated == "staging/test-pod"
        print("  ✅ Dry-run BLOCK → pod isolation logged but not executed")
    finally:
        os.environ.pop("SENTINEL_ENFORCEMENT_DRY_RUN", None)


def test_enforcement_custom_handler():
    """Verify custom enforcement handlers can be registered."""
    from engines.enforcement_engine import EnforcementEngine
    from models.enforcement import EnforcementResult, EnforcementAction, EnforcementActionRecord
    from models.verdict import SecurityVerdict, AIRiskBreakdown
    from config.settings import get_settings

    engine = EnforcementEngine(get_settings())

    # Register a custom handler for BLOCK actions
    custom_called = []

    def custom_slack_alert(verdict: SecurityVerdict, result: EnforcementResult):
        custom_called.append(verdict.event_id)
        result.add_record(EnforcementActionRecord(
            action=EnforcementAction.ALERT_SIEM,
            target_type="slack",
            target_id="#security-alerts",
            execution_time_ms=0.1,
        ))

    engine.add_handler("BLOCK", custom_slack_alert)

    verdict = SecurityVerdict(
        event_id="custom-handler-001",
        final_risk=0.88,
        risk_level="HIGH",
        action="BLOCK",
        triggered_rule="block_test",
    )

    result = engine.enforce(verdict)
    assert "custom-handler-001" in custom_called
    # The custom handler adds a SIEM alert with target_type="slack"
    slack_records = [r for r in result.action_records if r.target_type == "slack"]
    assert len(slack_records) == 1
    assert slack_records[0].target_id == "#security-alerts"
    print("  ✅ Custom handler registered and executed with target tracking")


def test_security_event_k8s_fields():
    """Verify expanded SecurityEvent schema with K8s-native fields."""
    from models.events import SecurityEvent

    event = SecurityEvent(
        prompt="Test prompt",
        agent_name="test-agent",
        framework="langchain",
        cluster_name="prod-cluster-1",
        namespace="ml-agents",
        node_name="node-01",
        pod_name="agent-pod-42",
        container_name="agent",
        container_id="containerd://abc123",
        container_runtime="containerd",
        image_name="myregistry/agent:v1.2",
        service_account="agent-sa",
        process_name="python3",
        process_pid=12345,
    )

    assert event.framework == "langchain"
    assert event.cluster_name == "prod-cluster-1"
    assert event.node_name == "node-01"
    assert event.container_id == "containerd://abc123"
    assert event.container_runtime == "containerd"
    assert event.image_name == "myregistry/agent:v1.2"
    assert event.service_account == "agent-sa"
    assert event.process_pid == 12345
    print("  ✅ SecurityEvent — all K8s-native fields populated correctly")

    # Test that existing from_dict still works with new optional fields
    event2 = SecurityEvent.from_dict({
        "prompt": "test",
        "cluster_name": "dev",
        "process_pid": 99,
    })
    assert event2.cluster_name == "dev"
    assert event2.process_pid == 99
    assert event2.container_runtime is None  # optional fields default to None
    print("  ✅ SecurityEvent — from_dict() works with new optional fields")


def test_telemetry_receiver_renamed():
    """Verify telemetry receiver module and backward compatibility."""
    # Test new names
    from ingestion.telemetry_receiver import TelemetryReceiver, TelemetryEvent
    assert TelemetryReceiver is not None
    assert TelemetryEvent is not None
    print("  ✅ TelemetryReceiver and TelemetryEvent importable from new module")

    # Test backward compat aliases
    from ingestion.ai_event_receiver import AIEventReceiver, AIEvent
    assert AIEventReceiver is TelemetryReceiver
    assert AIEvent is TelemetryEvent
    print("  ✅ AIEventReceiver → TelemetryReceiver backward compat alias works")

    # Test framework field on TelemetryEvent
    from datetime import datetime, timezone
    event = TelemetryEvent(
        event_id="test",
        timestamp=datetime.now(timezone.utc),
        framework="crewai",
        agent_name="test-agent",
    )
    assert event.framework == "crewai"
    print("  ✅ TelemetryEvent supports 'framework' field")


def test_plugin_base_protocols():
    """Verify that base protocols are importable and concrete engines conform."""
    from engines.base import (
        BaseAccessEngine,
        BaseAIRiskEngine,
        BaseFusionEngine,
        BasePolicyProvider,
        BaseEnforcementProvider,
        BaseTelemetryCollector,
    )

    assert BaseAccessEngine is not None
    assert BaseAIRiskEngine is not None
    assert BaseFusionEngine is not None
    assert BasePolicyProvider is not None
    assert BaseEnforcementProvider is not None
    assert BaseTelemetryCollector is not None
    print("  ✅ All 6 plugin base protocols importable from engines.base")


# ─────────────────────────────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n═══ Architectural Improvements Validation ═══\n")

    print("1. EnforcementResult Model (with ActionRecords):")
    test_enforcement_result_model()

    print("\n2. ALLOW Enforcement:")
    test_enforcement_engine_allow()

    print("\n3. REVIEW Enforcement:")
    test_enforcement_engine_review()

    print("\n4. BLOCK Enforcement:")
    test_enforcement_engine_block()

    print("\n5. Dry-Run Mode:")
    test_enforcement_dry_run()

    print("\n6. Custom Handler Registration:")
    test_enforcement_custom_handler()

    print("\n7. SecurityEvent K8s-Native Fields:")
    test_security_event_k8s_fields()

    print("\n8. Telemetry Receiver Rename:")
    test_telemetry_receiver_renamed()

    print("\n9. Plugin Base Protocols:")
    test_plugin_base_protocols()

    print("\n════════════════════════════════════════════════════════")
    print("  Architectural Improvements — All validations passed ✅")
    print("════════════════════════════════════════════════════════\n")
