"""Egress monitor wired into the live pipeline (watch-only).

Covers: SDK destinations field, receiver plumbing, SecurityEvent carry-through,
SecurityPipeline.process() egress check (verdict unchanged), and the
sentinel_egress_unapproved_total metric.
"""

import dataclasses
import os
import sys
from datetime import datetime, timezone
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


_VOLATILE_KEYS = {"event_id", "timestamp", "total_execution_time_ms", "execution_time_ms"}


def _strip_volatile(obj):
    """Recursively drop per-run identifiers and wall-clock fields."""
    if isinstance(obj, dict):
        # Audit record targets are freshly generated UUIDs on every run.
        volatile = set(_VOLATILE_KEYS)
        if obj.get("target_type") == "audit":
            volatile.add("target_id")
        return {
            k: _strip_volatile(v)
            for k, v in obj.items()
            if k not in volatile and not k.endswith("_timestamp")
        }
    if isinstance(obj, (list, tuple)):
        return [_strip_volatile(v) for v in obj]
    return obj


def _verdict_view(verdict) -> dict:
    return _strip_volatile(dataclasses.asdict(verdict))


def _enforcement_view(enforcement) -> dict:
    view = _strip_volatile(dataclasses.asdict(enforcement))
    view["actions_taken"] = [a.value if hasattr(a, "value") else a for a in enforcement.actions_taken]
    return view


def test_processor_counts_unapproved_destinations_and_verdict_unchanged(monkeypatch):
    pipeline = _pipeline(monkeypatch, "api.openai.com")
    before_metric = _findings_metric("financial-bot")

    with_dest = pipeline.process(
        _event(destinations=["api.openai.com", "evil.example.com"])
    )
    assert pipeline._egress_monitor.findings_total == 1
    assert _findings_metric("financial-bot") == before_metric + 1

    baseline = pipeline.process(_event())
    assert _verdict_view(with_dest.verdict) == _verdict_view(baseline.verdict)
    assert _enforcement_view(with_dest.enforcement) == _enforcement_view(baseline.enforcement)


def test_pipeline_result_has_one_finding_per_unapproved_destination(monkeypatch):
    pipeline = _pipeline(monkeypatch, "api.openai.com")

    result = pipeline.process(
        _event(destinations=["api.openai.com", "evil-a.example.com", "evil-b.example.com"])
    )

    assert [f.destination_host for f in result.egress_findings] == [
        "evil-a.example.com",
        "evil-b.example.com",
    ]
    assert all(f.agent_name == "financial-bot" for f in result.egress_findings)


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


def test_merged_event_carries_destinations():
    from ingestion.correlator import EventCorrelator
    from ingestion.ebpf_reader import EBPFWindow
    from ingestion.telemetry_receiver import TelemetryEvent

    window = EBPFWindow(window_id=1, window_start=datetime.now(timezone.utc))
    ai = TelemetryEvent(
        event_id="e2",
        timestamp=datetime.now(timezone.utc),
        agent_name="merge-bot",
        destinations=["api.openai.com", "evil.example.com"],
    )
    event = EventCorrelator._merged_event(window, ai)
    assert event.destinations == ["api.openai.com", "evil.example.com"]


# ── f. Input bounds on POST /events/ai ───────────────────────────────

def test_receiver_rejects_more_than_50_destinations(receiver_and_client):
    receiver, client = receiver_and_client
    resp = client.post(
        "/events/ai",
        json={"agent_name": "rag-bot", "destinations": [f"h{i}.example.com" for i in range(51)]},
    )
    assert resp.status_code == 422


def test_receiver_rejects_destination_longer_than_253_chars(receiver_and_client):
    receiver, client = receiver_and_client
    resp = client.post(
        "/events/ai",
        json={"agent_name": "rag-bot", "destinations": ["a" * 254]},
    )
    assert resp.status_code == 422


def test_receiver_accepts_50_short_destinations(receiver_and_client):
    receiver, client = receiver_and_client
    resp = client.post(
        "/events/ai",
        json={"agent_name": "rag-bot", "destinations": [f"h{i}.example.com" for i in range(50)]},
    )
    assert resp.status_code == 202


# ── g. Metric label cardinality ──────────────────────────────────────

@pytest.fixture
def fresh_label_set(monkeypatch):
    import metrics.prometheus as prom

    monkeypatch.setattr(prom, "_egress_agent_labels", set())
    return prom


def test_agent_label_overflow_after_100_distinct_names_goes_to_other(fresh_label_set):
    prom = fresh_label_set
    before_other = _findings_metric("other")
    for i in range(101):
        prom.record_egress_unapproved(f"card-agent-{i}")

    assert _findings_metric("card-agent-0") == 1.0
    assert _findings_metric("card-agent-99") == 1.0
    assert _findings_metric("card-agent-100") == 0.0
    assert _findings_metric("other") == before_other + 1


def test_known_agent_keeps_own_label_after_cap_reached(fresh_label_set):
    prom = fresh_label_set
    for i in range(100):
        prom.record_egress_unapproved(f"keep-agent-{i}")
    prom.record_egress_unapproved("overflow-agent")
    before_known = _findings_metric("keep-agent-7")
    before_other = _findings_metric("other")

    prom.record_egress_unapproved("keep-agent-7")

    assert _findings_metric("keep-agent-7") == before_known + 1
    assert _findings_metric("other") == before_other


@pytest.mark.parametrize("empty", [None, ""])
def test_empty_agent_name_maps_to_unknown(fresh_label_set, empty):
    prom = fresh_label_set
    before = _findings_metric("unknown")

    prom.record_egress_unapproved(empty)

    assert _findings_metric("unknown") == before + 1
    assert prom._egress_agent_labels == set()
