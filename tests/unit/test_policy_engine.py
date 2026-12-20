"""Unit tests for the policy engine and the legacy evaluator.

Uses the rules file that Settings points at by default (core/config/rules.yaml).
"""

import dataclasses

import pytest

from config.settings import CONFIG_DIR, Settings
from engines.policy_engine import PolicyEngine
from policy_engine import evaluator


DEFAULT_RULES = CONFIG_DIR / "rules.yaml"


def _default_settings() -> Settings:
    settings = Settings()
    settings.pipeline = dataclasses.replace(
        settings.pipeline, policy_rules_path=str(DEFAULT_RULES)
    )
    return settings


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine(_default_settings())


def _settings_with_rules(path) -> Settings:
    settings = Settings()
    settings.pipeline = dataclasses.replace(settings.pipeline, policy_rules_path=str(path))
    return settings


# ── Decisions on boundary scores (strict > / < operators) ───────────

def test_behavior_risk_above_0_8_is_blocked_as_exfiltration(engine):
    result = engine.evaluate({"behavior_risk": 0.81})
    assert (result.action, result.rule) == ("BLOCK", "block_exfiltration_behavior")


def test_behavior_risk_exactly_0_8_is_not_exfiltration_block(engine):
    result = engine.evaluate({"behavior_risk": 0.8})
    assert result.rule != "block_exfiltration_behavior"
    assert result.rule == "default"
    assert result.action == "REVIEW"


def test_prompt_and_context_exactly_0_6_do_not_trigger_leak_block(engine):
    result = engine.evaluate({"prompt_risk": 0.6, "context_risk": 0.6})
    assert result.action == "REVIEW"
    assert result.rule == "review_suspicious_activity"


def test_prompt_and_context_above_0_6_trigger_leak_block(engine):
    result = engine.evaluate({"prompt_risk": 0.61, "context_risk": 0.61})
    assert (result.action, result.rule) == ("BLOCK", "block_sensitive_data_leak")


def test_combined_attack_requires_access_above_0_7_and_behavior_above_0_6(engine):
    result = engine.evaluate({"access_risk": 0.71, "behavior_risk": 0.61})
    assert (result.action, result.rule) == ("BLOCK", "block_combined_attack")


def test_access_exactly_0_7_is_not_combined_attack(engine):
    result = engine.evaluate({"access_risk": 0.7, "behavior_risk": 0.61})
    assert result.rule != "block_combined_attack"


def test_low_risk_on_all_signals_is_allowed(engine):
    result = engine.evaluate({"prompt_risk": 0.1, "context_risk": 0.1, "access_risk": 0.1})
    assert (result.action, result.rule) == ("ALLOW", "allow_safe")


def test_allow_requires_strictly_below_0_3(engine):
    result = engine.evaluate({"prompt_risk": 0.3, "context_risk": 0.1, "access_risk": 0.1})
    assert result.action != "ALLOW"


def test_missing_scores_never_match_a_rule_and_fall_back_to_default(engine):
    result = engine.evaluate({})
    assert (result.action, result.rule) == ("REVIEW", "default")


def test_lower_priority_number_wins_when_several_rules_match(engine):
    # Matches block_exfiltration_behavior (priority 1) and review_suspicious_activity (priority 4).
    result = engine.evaluate({
        "behavior_risk": 0.9,
        "prompt_risk": 0.5,
        "context_risk": 0.5,
    })
    assert result.rule == "block_exfiltration_behavior"


def test_rules_are_applied_in_priority_order_not_file_order(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "rules:\n"
        "  - name: low_priority_allow\n"
        "    priority: 9\n"
        "    condition: {risk: '>0.5'}\n"
        "    action: ALLOW\n"
        "  - name: high_priority_block\n"
        "    priority: 1\n"
        "    condition: {risk: '>0.5'}\n"
        "    action: BLOCK\n"
        "default_action: REVIEW\n"
    )
    result = PolicyEngine(_settings_with_rules(rules)).evaluate({"risk": 0.9})
    assert (result.action, result.rule) == ("BLOCK", "high_priority_block")


def test_default_action_comes_from_rules_file(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: []\ndefault_action: ALLOW\n")
    result = PolicyEngine(_settings_with_rules(rules)).evaluate({"anything": 1.0})
    assert (result.action, result.rule) == ("ALLOW", "default")


# ── Operator parsing ────────────────────────────────────────────────

@pytest.mark.parametrize("value, expr, expected", [
    (0.5, ">=0.5", True),
    (0.4999, ">=0.5", False),
    (0.3, "<=0.3", True),
    (0.31, "<=0.3", False),
    (1.0, "==1.0", True),
    (0.99, "==1.0", False),
    (0.6, ">0.6", False),
    (0.2, "<0.3", True),
])
def test_check_condition_operators(value, expr, expected):
    assert PolicyEngine._check_condition(value, expr) is expected


@pytest.mark.parametrize("expr", [">abc", ">=", "~0.5", ""])
def test_malformed_condition_expression_does_not_raise_and_does_not_match(expr):
    assert PolicyEngine._check_condition(0.9, expr) is False


def test_none_value_never_matches():
    assert PolicyEngine._check_condition(None, ">0.1") is False


# ── Legacy module-level evaluator (policy_engine/evaluator.py) ──────

def test_legacy_evaluator_blocks_exfiltration():
    result = evaluator.evaluate_policy({"behavior_risk": 0.9})
    assert result == {"action": "BLOCK", "rule": "block_exfiltration_behavior"}


def test_legacy_evaluator_default_when_no_rule_matches():
    assert evaluator.evaluate_policy({}) == {"action": "REVIEW", "rule": "default"}


def test_legacy_evaluator_agrees_with_engine_on_boundary_cases(engine):
    cases = [
        {"behavior_risk": 0.8},
        {"prompt_risk": 0.6, "context_risk": 0.6},
        {"prompt_risk": 0.61, "context_risk": 0.61},
        {"access_risk": 0.7, "behavior_risk": 0.61},
        {"prompt_risk": 0.1, "context_risk": 0.1, "access_risk": 0.1},
        {"prompt_risk": 0.3, "context_risk": 0.1, "access_risk": 0.1},
    ]
    for scores in cases:
        new = engine.evaluate(scores)
        old = evaluator.evaluate_policy(scores)
        assert {"action": new.action, "rule": new.rule} == old, scores
