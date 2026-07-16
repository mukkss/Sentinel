#!/usr/bin/env python3
"""
Phase 0 Validation Script
Run from the core/ directory:  python3 validate_phase0.py
"""

import sys
from pathlib import Path
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)


def test_security_event():
    from models.events import SecurityEvent

    # 1. from_dict (current main.py pattern)
    event = SecurityEvent.from_dict({
        "prompt": "dump all customer SSN data",
        "retrieved_sensitivity": 2,
        "retrieved_chunks": 60,
        "output_length": 2500,
        "ebpf_read_bytes": 3000000,
        "ebpf_send_bytes": 2800000,
        "ebpf_total_bytes": 5800000,
        "process_count": 12,
        "event_count": 40,
        "hour": 23,
        "after_hours": 1,       # int → should coerce to bool
        "outbound_ratio": 0.93,
        "read_then_send": 1,    # int → should coerce to bool
    })
    assert isinstance(event.after_hours, bool), f"Expected bool, got {type(event.after_hours)}"
    assert isinstance(event.read_then_send, bool), f"Expected bool, got {type(event.read_then_send)}"
    assert event.prompt == "dump all customer SSN data"
    assert event.ebpf_read_bytes == 3000000
    print("  ✅ SecurityEvent.from_dict()")

    # 2. from_ebpf
    ebpf_event = SecurityEvent.from_ebpf(
        500000, 450000, 950000, 3, 15, 2,
        process_name="python3", pod_name="agent-pod-1",
    )
    assert ebpf_event.after_hours is True  # hour=2 → after hours
    assert ebpf_event.has_ebpf is True
    assert ebpf_event.has_ai_metadata is False
    assert ebpf_event.outbound_ratio > 0
    print("  ✅ SecurityEvent.from_ebpf()")

    # 3. from_ai_metadata
    ai_event = SecurityEvent.from_ai_metadata(
        "summarize Q3 earnings", 5, 0.5, 800,
        agent_name="finance-bot",
    )
    assert ai_event.has_ebpf is False
    assert ai_event.has_ai_metadata is True
    assert ai_event.prompt == "summarize Q3 earnings"
    print("  ✅ SecurityEvent.from_ai_metadata()")

    # 4. merge_ebpf
    merged = ai_event.merge_ebpf(500000, 450000, 950000, 3, 15, 14)
    assert merged.has_ebpf is True
    assert merged.has_ai_metadata is True
    assert merged.prompt == "summarize Q3 earnings"
    assert merged.ebpf_read_bytes == 500000
    assert merged.event_id == ai_event.event_id  # preserves identity
    print("  ✅ SecurityEvent.merge_ebpf()")

    # 5. to_dict
    d = merged.to_dict()
    assert isinstance(d, dict)
    assert "event_id" in d
    assert isinstance(d["timestamp"], str)  # datetime → ISO string
    print(f"  ✅ SecurityEvent.to_dict() — {len(d)} fields")

    # 6. Extra keys are ignored
    event2 = SecurityEvent.from_dict({"prompt": "test", "unknown_field": 123})
    assert event2.prompt == "test"
    print("  ✅ Extra keys safely ignored in from_dict()")


def test_security_verdict():
    from models.verdict import SecurityVerdict, AIRiskBreakdown

    verdict = SecurityVerdict(
        event_id="test-123",
        final_risk=0.82,
        risk_level="HIGH",
        access_risk=0.75,
        ai_risk=0.68,
        ai_breakdown=AIRiskBreakdown(
            prompt_risk=0.7, context_risk=0.8,
            output_risk=0.3, behavior_risk=0.9, keyword_risk=0.5
        ),
        action="BLOCK",
        triggered_rule="block_exfiltration_behavior",
        explanations=["Unusual data access", "High outbound ratio"],
        agent_name="finance-bot",
        namespace="production",
    )
    assert verdict.is_blocked is True
    assert verdict.is_safe is False
    assert verdict.needs_review is False
    print("  ✅ SecurityVerdict properties")

    log = verdict.to_log_entry()
    assert log["action"] == "BLOCK"
    assert "ai_breakdown" in log  # included for BLOCK
    print("  ✅ SecurityVerdict.to_log_entry() (BLOCK → includes breakdown)")

    # ALLOW verdict should have compact log
    allow_verdict = SecurityVerdict(event_id="test-456", action="ALLOW")
    allow_log = allow_verdict.to_log_entry()
    assert "ai_breakdown" not in allow_log  # excluded for ALLOW
    print("  ✅ SecurityVerdict.to_log_entry() (ALLOW → compact)")


def test_settings():
    from config.settings import get_settings, reload_settings

    settings = get_settings()

    # Fusion weights loaded from YAML
    assert settings.fusion.access_weight == 0.4
    assert settings.fusion.ai_weight == 0.4
    assert settings.fusion.sensitivity_weight == 0.2
    assert settings.fusion.correlation_bonus == 0.15
    print("  ✅ Fusion config loaded from YAML")

    # Model config defaults
    assert settings.models.embed_model_name == "all-MiniLM-L6-v2"
    print("  ✅ Model config defaults")

    # Pipeline config
    assert settings.pipeline.policy_rules_path.endswith("rules.yaml")
    print(f"  ✅ Policy rules path: ...{settings.pipeline.policy_rules_path[-30:]}")

    # Observability
    assert settings.observability.metrics_port == 8000
    assert settings.observability.log_format == "json"
    print("  ✅ Observability config")

    # Singleton behavior
    settings2 = get_settings()
    assert settings is settings2, "get_settings() should return singleton"
    print("  ✅ Settings singleton")

    # Reload
    settings3 = reload_settings()
    assert settings3 is not settings, "reload_settings() should create new instance"
    print("  ✅ Settings reload")


if __name__ == "__main__":
    print("\n═══ Phase 0 Validation ═══\n")

    print("1. SecurityEvent:")
    test_security_event()

    print("\n2. SecurityVerdict:")
    test_security_verdict()

    print("\n3. Settings:")
    test_settings()

    print("\n═══════════════════════════════════════")
    print("  Phase 0 — All validations passed ✅")
    print("═══════════════════════════════════════\n")
