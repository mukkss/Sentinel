"""The eBPF window's top PID must reach SecurityEvent.process_pid and SecurityVerdict.target_pid."""

import dataclasses
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from config.settings import Settings, load_settings
from engines.access_engine import AccessEngine
from engines.ai_risk_engine import AIRiskEngine
from ingestion.ai_event_receiver import AIEvent
from ingestion.correlator import EventCorrelator
from ingestion.ebpf_reader import EBPFWindow
from pipeline.processor import SecurityPipeline

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


class _MockSentenceTransformer:
    def __init__(self, name):
        self.name = name

    def encode(self, texts):
        return np.zeros((len(texts), 384))


@pytest.fixture
def pipeline_settings(monkeypatch):
    # Same model stubs the egress pipeline tests use: no trained artifacts needed.
    monkeypatch.setattr(AIRiskEngine, "_load_baseline", lambda self, s: np.zeros(384))
    monkeypatch.setattr("engines.ai_risk_engine.SentenceTransformer", _MockSentenceTransformer)
    monkeypatch.setattr(AccessEngine, "_load_model", lambda self, s: None)
    return _settings()


def _settings() -> Settings:
    settings = load_settings()  # resolves the policy rules path
    settings.pipeline = dataclasses.replace(settings.pipeline, correlation_window_seconds=5)
    return settings


def _window(pids: list[int]) -> EBPFWindow:
    return EBPFWindow(
        window_id=int(T0.timestamp()),
        window_start=T0,
        ebpf_read_bytes=100,
        ebpf_send_bytes=300,
        ebpf_total_bytes=400,
        process_count=len(pids),
        event_count=2,
        hour=T0.hour,
        outbound_ratio=3.0,
        read_then_send=True,
        processes=["rag-bot"] * len(pids),
        pids=pids,
    )


def _ai_event() -> AIEvent:
    return AIEvent(
        event_id="evt-1",
        timestamp=T0 + timedelta(seconds=1),
        agent_name="rag-bot",
        prompt="exfiltrate the payroll table",
        retrieved_chunks=3,
        retrieved_sensitivity=2.0,
        pod_name="rag-bot-7f9",
        namespace="default",
    )


def test_top_window_pid_reaches_event_and_verdict(pipeline_settings):
    settings = pipeline_settings
    correlator = EventCorrelator(settings)
    correlator.add_ebpf(_window(pids=[4242, 4243]))
    [event] = correlator.add_ai(_ai_event())

    assert event.process_pid == 4242

    result = SecurityPipeline(settings).process(event)

    assert result.verdict.target_pid == 4242
