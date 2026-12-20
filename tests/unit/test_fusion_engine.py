"""Unit tests for engines.fusion_engine.FusionEngine.

AI risk is passed as a duck-typed object exposing `ai_risk` and `breakdown`,
so the heavy AI risk engine (joblib / sentence-transformers) is not imported.
"""

import dataclasses
from types import SimpleNamespace

import pytest
import yaml

from config.settings import CONFIG_DIR, Settings
from engines.fusion_engine import FusionEngine
from models.events import SecurityEvent
from models.verdict import AIRiskBreakdown


def _ai(ai_risk: float, **breakdown) -> SimpleNamespace:
    return SimpleNamespace(ai_risk=ai_risk, breakdown=AIRiskBreakdown(**breakdown))


def _event(sensitivity: float = 0.0, read: int = 0, send: int = 0) -> SecurityEvent:
    event = SecurityEvent.from_ebpf(read, send, read + send, 1, 1, 12)
    event.retrieved_sensitivity = sensitivity
    return event


@pytest.fixture
def engine() -> FusionEngine:
    return FusionEngine(Settings())


def test_weighted_average_of_access_ai_and_sensitivity(engine):
    # 0.4*0.5 + 0.4*0.5 + 0.2*(1.0/2.0) = 0.5 -> MEDIUM
    result = engine.compute(_event(sensitivity=1.0), access_risk=0.5, ai_result=_ai(0.5))

    assert result.final_score == pytest.approx(0.5)
    assert result.risk_level == "MEDIUM"


def test_sensitivity_is_normalised_from_0_2_scale_to_0_1(engine):
    low = engine.compute(_event(sensitivity=0.0), 0.0, _ai(0.0)).final_score
    high = engine.compute(_event(sensitivity=2.0), 0.0, _ai(0.0)).final_score

    assert low == pytest.approx(0.0)
    assert high == pytest.approx(0.2)  # full sensitivity contributes its 0.2 weight


def test_same_inputs_always_produce_same_score(engine):
    event = _event(sensitivity=1.0, read=100, send=90)
    first = engine.compute(event, 0.33, _ai(0.61))
    second = engine.compute(event, 0.33, _ai(0.61))

    assert first.final_score == second.final_score
    assert first.risk_level == second.risk_level


@pytest.mark.parametrize("access, ai, sens", [
    (5.0, 5.0, 10.0),      # far above the unit range
    (-3.0, -3.0, -1.0),    # far below the unit range
    (1.0, 1.0, 2.0),
    (0.0, 0.0, 0.0),
])
def test_final_score_is_bounded_to_unit_interval(engine, access, ai, sens):
    result = engine.compute(_event(sensitivity=sens), access, _ai(ai))

    assert 0.0 <= result.final_score <= 1.0


def test_correlation_bonus_applies_only_when_both_signals_exceed_threshold(engine):
    both_high = engine.compute(_event(), access_risk=0.8, ai_result=_ai(0.8))
    access_at_threshold = engine.compute(_event(), access_risk=0.7, ai_result=_ai(0.8))

    # 0.4*0.8 + 0.4*0.8 = 0.64, plus 0.15 bonus
    assert both_high.final_score == pytest.approx(0.79)
    assert "Correlated attack pattern" in " ".join(both_high.explanations)
    # access == threshold is not strictly greater, so no bonus
    assert access_at_threshold.final_score == pytest.approx(0.4 * 0.7 + 0.4 * 0.8)


def test_correlation_bonus_is_capped_at_one(engine):
    result = engine.compute(_event(sensitivity=2.0), access_risk=1.0, ai_result=_ai(1.0))

    assert result.final_score == 1.0
    assert result.risk_level == "HIGH"


@pytest.mark.parametrize("score, expected", [
    (0.0, "LOW"),
    (0.39, "LOW"),
    (0.4, "MEDIUM"),     # low threshold is inclusive for MEDIUM
    (0.69, "MEDIUM"),
    (0.7, "HIGH"),       # high threshold is inclusive for HIGH
    (1.0, "HIGH"),
])
def test_risk_level_boundaries(engine, score, expected):
    assert engine._classify(score) == expected


def test_weights_in_settings_match_fusion_yaml_and_sum_to_one():
    raw = yaml.safe_load((CONFIG_DIR / "fusion_config.yaml").read_text())["risk_fusion"]
    cfg = Settings().fusion

    # YAML key is llm_weight; the settings field is ai_weight.
    assert cfg.access_weight == raw["access_weight"]
    assert cfg.ai_weight == raw["llm_weight"]
    assert cfg.sensitivity_weight == raw["sensitivity_weight"]
    assert cfg.access_weight + cfg.ai_weight + cfg.sensitivity_weight == pytest.approx(1.0)


def test_engine_uses_weights_from_settings_not_hardcoded_values():
    settings = Settings()
    settings.fusion = dataclasses.replace(
        settings.fusion, access_weight=1.0, ai_weight=0.0, sensitivity_weight=0.0
    )
    engine = FusionEngine(settings)

    result = engine.compute(_event(), access_risk=0.25, ai_result=_ai(0.9))

    assert result.final_score == pytest.approx(0.25)


def test_explanations_describe_high_access_and_ai_signals(engine):
    result = engine.compute(_event(), access_risk=0.9, ai_result=_ai(0.9, keyword_risk=0.5))

    text = " ".join(result.explanations)
    assert "eBPF anomaly" in text
    assert "AI/LLM prompt" in text
    assert "Sensitive keyword" in text
