"""Egress monitor wired into the live pipeline (watch-only).

Covers: SDK destinations field, receiver plumbing, SecurityEvent carry-through,
SecurityPipeline.process() egress check (verdict unchanged), and the
sentinel_egress_unapproved_total metric.
"""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest
import uvicorn
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

SDK_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "sdk", "python")
)
if SDK_DIR not in sys.path:
    sys.path.insert(0, SDK_DIR)

from sentinel_sdk.client import SentinelInstrumentation  # noqa: E402

from config.settings import Settings, load_settings  # noqa: E402
from ingestion.telemetry_receiver import TelemetryReceiver  # noqa: E402
from models.events import SecurityEvent  # noqa: E402
from pipeline.processor import SecurityPipeline  # noqa: E402


# ── a. SDK ───────────────────────────────────────────────────────────

def test_sdk_track_event_sends_destinations():
    client = SentinelInstrumentation(endpoint="http://x:9090", agent_name="a")
    with patch("sentinel_sdk.client.requests.post") as post:
        post.return_value = MagicMock()
        client.track_event(prompt="hi", destinations=["api.openai.com"])
        client.shutdown(wait=True)

    assert post.call_args.kwargs["json"]["destinations"] == ["api.openai.com"]


def test_sdk_omits_destinations_key_when_not_given():
    client = SentinelInstrumentation(endpoint="http://x:9090", agent_name="a")
    with patch("sentinel_sdk.client.requests.post") as post:
        post.return_value = MagicMock()
        client.track_event(prompt="hi")
        client.shutdown(wait=True)

    assert "destinations" not in post.call_args.kwargs["json"]


# ── b. Receiver ──────────────────────────────────────────────────────

@pytest.fixture
def receiver_and_client(monkeypatch):
    captured = {}

    def fake_run(self):
        captured["app"] = self.config.app

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    receiver = TelemetryReceiver(Settings())
    receiver._run_server()
    return receiver, TestClient(captured["app"])


def test_receiver_queues_destinations(receiver_and_client):
    receiver, client = receiver_and_client
    resp = client.post(
        "/events/ai",
        json={"agent_name": "rag-bot", "destinations": ["api.openai.com"]},
    )
    assert resp.status_code == 202
    event = receiver.get_event(timeout=0.5)
    assert event is not None
    assert event.destinations == ["api.openai.com"]


# ── c, d, e. Processor + metric ──────────────────────────────────────

def _pipeline(monkeypatch, allowlist: str) -> SecurityPipeline:
    # Stub heavy ML loads (no model downloads in unit tests), as the engine tests do.
    import numpy as np
    from engines.access_engine import AccessEngine
    from engines.ai_risk_engine import AIRiskEngine

    class _MockSentenceTransformer:
        def __init__(self, name):
            self.name = name

        def encode(self, texts):
            return np.zeros((len(texts), 384))

    monkeypatch.setattr(AIRiskEngine, "_load_baseline", lambda self, s: np.zeros(384))
    monkeypatch.setattr("engines.ai_risk_engine.SentenceTransformer", _MockSentenceTransformer)
    monkeypatch.setattr(AccessEngine, "_load_model", lambda self, s: None)
    monkeypatch.setenv("SENTINEL_EGRESS_ALLOWLIST", allowlist)
    return SecurityPipeline(load_settings())


def _event(**kwargs) -> SecurityEvent:
    base = dict(agent_name="financial-bot", prompt="summarise salaries", output_length=120)
    base.update(kwargs)
    return SecurityEvent(**base)


def _findings_metric(agent: str) -> float:
    return REGISTRY.get_sample_value(
        "sentinel_egress_unapproved_total", {"agent": agent}
    ) or 0.0


def test_processor_counts_unapproved_destinations_and_verdict_unchanged(monkeypatch):
    pipeline = _pipeline(monkeypatch, "api.openai.com")
    before_metric = _findings_metric("financial-bot")

    with_dest = pipeline.process(
        _event(destinations=["api.openai.com", "evil.example.com"])
    )
    assert pipeline._egress_monitor.findings_total == 1
    assert _findings_metric("financial-bot") == before_metric + 1

    baseline = pipeline.process(_event())
    assert with_dest.verdict.action == baseline.verdict.action
    assert with_dest.verdict.triggered_rule == baseline.verdict.triggered_rule
    assert with_dest.verdict.final_risk == pytest.approx(baseline.verdict.final_risk)


def test_empty_allowlist_produces_no_findings_and_no_metric_change(monkeypatch):
    pipeline = _pipeline(monkeypatch, "")
    before_metric = _findings_metric("idle-bot")

    pipeline.process(_event(agent_name="idle-bot", destinations=["evil.example.com"]))

    assert pipeline._egress_monitor.findings_total == 0
    assert _findings_metric("idle-bot") == before_metric


def test_metric_increments_per_finding_labelled_by_agent(monkeypatch):
    pipeline = _pipeline(monkeypatch, "api.openai.com")
    before = _findings_metric("metric-bot")

    pipeline.process(
        _event(agent_name="metric-bot", destinations=["evil-1.example.com", "evil-2.example.com"])
    )

    assert _findings_metric("metric-bot") == before + 2


def test_correlator_carries_destinations_into_security_event():
    from datetime import datetime, timezone

    from ingestion.correlator import EventCorrelator
    from ingestion.telemetry_receiver import TelemetryEvent

    ai = TelemetryEvent(
        event_id="e1",
        timestamp=datetime.now(timezone.utc),
        agent_name="carry-bot",
        destinations=["api.openai.com"],
    )
    event = EventCorrelator._ai_only_event(ai)
    assert event.destinations == ["api.openai.com"]
