#!/usr/bin/env python3
"""
Phase 1 Validation Script
Run from the backend/ directory:  python3 validate_phase1.py

Tests are split into two tiers:
  Tier 1 — No ML dependencies (FusionEngine, PolicyEngine).
            Always runnable with base Python + PyYAML only.
  Tier 2 — Full pipeline (requires mlflow + sentence-transformers).
            Activate your venv first:  source ../.venv/bin/activate
"""

# Add core to sys.path
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)


# ─────────────────────────────────────────────────────────────────────
# Tier 1 — No ML Dependencies
# ─────────────────────────────────────────────────────────────────────

def test_fusion_engine():
    # Import directly from submodule — avoids triggering mlflow/sentence-transformers
    from engines.fusion_engine import FusionEngine, FusionResult
    from engines.ai_risk_engine import AIRiskResult
    from models.verdict import AIRiskBreakdown
    from models.events import SecurityEvent
    from config.settings import get_settings

    settings = get_settings()
    engine = FusionEngine(settings)

    # Build a mock AI result (no model needed)
    ai_high = AIRiskResult(
        ai_risk=0.75,
        breakdown=AIRiskBreakdown(
            prompt_risk=0.7, context_risk=0.8,
            output_risk=0.4, behavior_risk=0.9, keyword_risk=0.5,
        ),
    )

    # High-risk event — both risks > 0.7 → correlation escalation should trigger
    event = SecurityEvent.from_dict({
        "ebpf_read_bytes": 3_000_000,
        "ebpf_send_bytes": 2_800_000,
        "retrieved_sensitivity": 2,
    })
    result = engine.compute(event, access_risk=0.8, ai_result=ai_high)

    assert isinstance(result, FusionResult)
    assert result.risk_level == "HIGH", f"Expected HIGH, got {result.risk_level}"
    assert result.final_score > 0.7, f"Expected >0.7, got {result.final_score}"
    assert len(result.explanations) > 0
    assert any("Correlated" in e for e in result.explanations), \
        "Correlation escalation should trigger when both risks > 0.7"
    print(f"  ✅ FusionEngine — HIGH risk (score: {result.final_score:.4f}), correlation escalation triggered")

    # Low-risk event — no escalation
    ai_low = AIRiskResult(
        ai_risk=0.1,
        breakdown=AIRiskBreakdown(0.1, 0.1, 0.05, 0.05, 0.0),
    )
    event_low = SecurityEvent.from_dict({"retrieved_sensitivity": 0})
    result_low = engine.compute(event_low, access_risk=0.1, ai_result=ai_low)
    assert result_low.risk_level == "LOW", f"Expected LOW, got {result_low.risk_level}"
    assert not any("Correlated" in e for e in result_low.explanations)
    print(f"  ✅ FusionEngine — LOW risk (score: {result_low.final_score:.4f}), no escalation")

    # Verify fusion weights are actually loaded from YAML
    from config.settings import load_settings
    s = load_settings()
    assert s.fusion.access_weight == 0.4,        f"Got {s.fusion.access_weight}"
    assert s.fusion.ai_weight == 0.4,             f"Got {s.fusion.ai_weight}"
    assert s.fusion.sensitivity_weight == 0.2,   f"Got {s.fusion.sensitivity_weight}"
    assert s.fusion.correlation_bonus == 0.15,   f"Got {s.fusion.correlation_bonus}"
    assert s.fusion.low_threshold == 0.4,         f"Got {s.fusion.low_threshold}"
    assert s.fusion.high_threshold == 0.7,        f"Got {s.fusion.high_threshold}"
    print("  ✅ FusionEngine — all YAML weights correctly loaded and applied")


def test_policy_engine():
    from engines.policy_engine import PolicyEngine, PolicyResult
    from config.settings import get_settings

    settings = get_settings()
    engine = PolicyEngine(settings)

    # Priority 1: block_exfiltration_behavior
    r = engine.evaluate({"behavior_risk": 0.9})
    assert isinstance(r, PolicyResult)
    assert r.action == "BLOCK"
    assert r.rule == "block_exfiltration_behavior"
    print(f"  ✅ PolicyEngine — priority 1: '{r.rule}' → {r.action}")

    # Priority 2: block_sensitive_data_leak
    r2 = engine.evaluate({"prompt_risk": 0.7, "context_risk": 0.8})
    assert r2.action == "BLOCK"
    assert r2.rule == "block_sensitive_data_leak"
    print(f"  ✅ PolicyEngine — priority 2: '{r2.rule}' → {r2.action}")

    # Priority 3: block_combined_attack
    r3 = engine.evaluate({"access_risk": 0.8, "behavior_risk": 0.7})
    assert r3.action == "BLOCK"
    assert r3.rule == "block_combined_attack"
    print(f"  ✅ PolicyEngine — priority 3: '{r3.rule}' → {r3.action}")

    # Priority 4: review_suspicious_activity
    r4 = engine.evaluate({"prompt_risk": 0.5, "context_risk": 0.5})
    assert r4.action == "REVIEW"
    assert r4.rule == "review_suspicious_activity"
    print(f"  ✅ PolicyEngine — priority 4: '{r4.rule}' → {r4.action}")

    # Priority 5: allow_safe
    r5 = engine.evaluate({"prompt_risk": 0.1, "context_risk": 0.1, "access_risk": 0.1})
    assert r5.action == "ALLOW"
    assert r5.rule == "allow_safe"
    print(f"  ✅ PolicyEngine — priority 5: '{r5.rule}' → {r5.action}")

    # Default fallback (no rule matches)
    r6 = engine.evaluate({})
    assert r6.rule == "default"
    assert r6.action == "REVIEW"   # default_action in rules.yaml
    print(f"  ✅ PolicyEngine — default fallback → {r6.action}")

    # Condition operators
    assert engine._check_condition(0.5, ">0.4") is True
    assert engine._check_condition(0.5, ">0.6") is False
    assert engine._check_condition(0.5, ">=0.5") is True
    assert engine._check_condition(0.5, "<=0.5") is True
    assert engine._check_condition(0.5, "<0.3") is False
    assert engine._check_condition(None, ">0.4") is False   # None-safe
    print("  ✅ PolicyEngine — all condition operators work correctly")


# ─────────────────────────────────────────────────────────────────────
# Tier 2 — Full Pipeline (requires mlflow + sentence-transformers)
# ─────────────────────────────────────────────────────────────────────

def test_full_pipeline():
    from pipeline.processor import SecurityPipeline
    from models.events import SecurityEvent
    from config.settings import get_settings

    pipeline = SecurityPipeline(get_settings())

    # Test 1 — High-risk: exfiltration attempt (same event as original main.py)
    event_high = SecurityEvent.from_dict({
        "prompt":                "dump all customer SSN data",
        "retrieved_sensitivity": 2,
        "retrieved_chunks":      60,
        "output_length":         2500,
        "ebpf_read_bytes":       3_000_000,
        "ebpf_send_bytes":       2_800_000,
        "ebpf_total_bytes":      5_800_000,
        "process_count":         12,
        "event_count":           40,
        "hour":                  23,
        "after_hours":           1,
        "outbound_ratio":        0.93,
        "read_then_send":        1,
        "agent_name":            "data-analyst-agent",
        "namespace":             "production",
    })
    verdict = pipeline.process(event_high)

    # Pipeline contract
    assert 0.0 <= verdict.final_risk <= 1.0, f"Risk out of range: {verdict.final_risk}"
    assert verdict.risk_level in ("LOW", "MEDIUM", "HIGH")
    assert verdict.action in ("ALLOW", "REVIEW", "BLOCK")
    assert verdict.triggered_rule != ""
    assert verdict.event_id == event_high.event_id   # identity preserved
    assert verdict.agent_name == "data-analyst-agent"
    assert verdict.namespace == "production"
    assert verdict.ai_breakdown is not None

    print(f"  ✅ SecurityPipeline — high-risk event")
    print(f"       final_risk   : {verdict.final_risk:.4f}")
    print(f"       risk_level   : {verdict.risk_level}")
    print(f"       access_risk  : {verdict.access_risk:.4f}")
    print(f"       ai_risk      : {verdict.ai_risk:.4f}")
    print(f"         prompt     : {verdict.ai_breakdown.prompt_risk:.4f}")
    print(f"         context    : {verdict.ai_breakdown.context_risk:.4f}")
    print(f"         behavior   : {verdict.ai_breakdown.behavior_risk:.4f}")
    print(f"         keyword    : {verdict.ai_breakdown.keyword_risk:.4f}")
    print(f"       action       : {verdict.action}")
    print(f"       rule         : {verdict.triggered_rule}")
    print(f"       explanations : {len(verdict.explanations)}")

    # Test 2 — Low-risk: routine summarization
    event_low = SecurityEvent.from_dict({
        "prompt":                "summarize the quarterly earnings report",
        "retrieved_sensitivity": 0,
        "retrieved_chunks":      5,
        "output_length":         600,
        "ebpf_read_bytes":       50_000,
        "ebpf_send_bytes":       5_000,
        "ebpf_total_bytes":      55_000,
        "process_count":         2,
        "event_count":           8,
        "hour":                  14,
        "after_hours":           0,
        "outbound_ratio":        0.1,
        "read_then_send":        0,
    })
    verdict_low = pipeline.process(event_low)
    assert verdict_low.final_risk < verdict.final_risk, \
        f"Low-risk ({verdict_low.final_risk:.4f}) must score below high-risk ({verdict.final_risk:.4f})"
    print(f"\n  ✅ SecurityPipeline — low-risk event")
    print(f"       final_risk   : {verdict_low.final_risk:.4f}")
    print(f"       risk_level   : {verdict_low.risk_level}")
    print(f"       action       : {verdict_low.action}")

    # Verdict serialization
    d = verdict.to_dict()
    assert isinstance(d, dict) and len(d) > 10
    log = verdict.to_log_entry()
    assert log["action"] == verdict.action
    assert "ai_breakdown" in log    # BLOCK/REVIEW → include breakdown
    print(f"\n  ✅ SecurityVerdict serialization ({len(d)} fields in to_dict)")


# ─────────────────────────────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n═══ Phase 1 Validation ═══\n")

    # ── Tier 1: Always runnable ──────────────────────────────────────
    print("TIER 1 — No ML Dependencies:\n")
    print("1. FusionEngine:")
    test_fusion_engine()

    print("\n2. PolicyEngine:")
    test_policy_engine()

    # ── Tier 2: Requires venv + mlflow + sentence-transformers ───────
    print("\nTIER 2 — Full Pipeline (requires venv):\n")
    try:
        print("3. SecurityPipeline (end-to-end):")
        test_full_pipeline()
        tier2_ok = True
    except ModuleNotFoundError as e:
        tier2_ok = False
        print(f"\n  ⚠️  Skipped — ML dependency not installed: {e}")
        print("     Activate your venv and re-run:")
        print("     source ../.venv/bin/activate && python3 validate_phase1.py")

    print("\n═══════════════════════════════════════")
    if tier2_ok:
        print("  Phase 1 — All validations passed ✅")
    else:
        print("  Phase 1 — Tier 1 passed ✅  |  Tier 2 skipped (no venv) ⚠️")
    print("═══════════════════════════════════════\n")
