"""
Sentinel — Event Correlator Stress Test

Validates the EventCorrelator under difficult conditions:
- Out-of-order events (eBPF window before the AI event, and the reverse)
- Stale event flushing (unmatched events become single-source SecurityEvents)
- Multi-agent collisions (two AI events in the same time slot)
"""

import uuid
from datetime import datetime, timedelta, timezone

import pytest

from config.settings import get_settings
from ingestion.correlator import EventCorrelator
from ingestion.ebpf_reader import EBPFWindow
from ingestion.telemetry_receiver import TelemetryEvent


def create_ai_event(
    timestamp: datetime,
    process_name: str = "python3",
    pod_name: str | None = None,
    namespace: str | None = None,
) -> TelemetryEvent:
    return TelemetryEvent(
        event_id=str(uuid.uuid4()),
        timestamp=timestamp,
        agent_name="stress-agent",
        framework="stress-framework",
        prompt="Stress test prompt",
        process_name=process_name,
        pod_name=pod_name,
        namespace=namespace,
    )


def create_ebpf_window(
    timestamp: datetime,
    process_name: str = "python3",
    pod_name: str | None = None,
) -> EBPFWindow:
    # EBPFWindow carries aggregated features only. Process/pod names are the
    # only identity the correlator can match on, so they go into `processes`.
    processes = [process_name] + ([pod_name] if pod_name else [])
    return EBPFWindow(
        window_id=int(timestamp.timestamp()),
        window_start=timestamp,
        ebpf_read_bytes=1000,
        ebpf_send_bytes=800,
        ebpf_total_bytes=1800,
        process_count=len(processes),
        event_count=5,
        hour=timestamp.hour,
        after_hours=(timestamp.hour < 6 or timestamp.hour > 20),
        outbound_ratio=0.8,
        read_then_send=True,
        processes=processes,
    )


def test_perfect_match_and_out_of_order():
    settings = get_settings()
    correlator = EventCorrelator(settings)
    base_time = datetime.now(timezone.utc)

    # 1. Perfect match: AI event first, then its eBPF window
    ai1 = create_ai_event(base_time, pod_name="pod-1", namespace="ns-1")
    ebpf1 = create_ebpf_window(base_time, pod_name="pod-1")

    assert correlator.add_ai(ai1) == []          # buffered, waiting for eBPF
    out = correlator.add_ebpf(ebpf1)
    assert len(out) == 1
    assert out[0].has_ai_metadata and out[0].has_ebpf

    # 2. Out of order: eBPF window arrives before the AI event
    t2 = base_time + timedelta(seconds=2)
    ai2 = create_ai_event(t2, pod_name="pod-2", namespace="ns-2")
    ebpf2 = create_ebpf_window(t2, pod_name="pod-2")

    assert correlator.add_ebpf(ebpf2) == []      # buffered, waiting for AI
    out = correlator.add_ai(ai2)
    assert len(out) == 1
    assert out[0].has_ai_metadata and out[0].has_ebpf


def test_stale_events_flush_as_partial_events():
    settings = get_settings()
    correlator = EventCorrelator(settings)
    # Every pending event is considered stale immediately
    correlator._max_age = 0.0
    now = datetime.now(timezone.utc)
    # Far enough apart in time that the two events cannot match each other
    correlator.add_ai(create_ai_event(now - timedelta(minutes=5), pod_name="pod-stale-ai"))
    correlator.add_ebpf(create_ebpf_window(now - timedelta(hours=1), pod_name="pod-stale-ebpf"))

    flushed = correlator.flush_stale()
    assert len(flushed) == 2
    assert any(e.has_ai_metadata and not e.has_ebpf for e in flushed)
    assert any(not e.has_ai_metadata and e.has_ebpf for e in flushed)


@pytest.mark.xfail(
    strict=True,
    reason=(
        "BUG: EventCorrelator._names_compatible always returns True, so the first "
        "time-matching AI event wins instead of the one whose process name matches. "
        "Fix belongs in a separate production PR; this test flips to XPASS when fixed."
    ),
)
def test_multi_agent_collision_resolves_by_process_name():
    """Two agents in the same pod and time slot; the eBPF window belongs to agent-b."""
    settings = get_settings()
    correlator = EventCorrelator(settings)
    t = datetime.now(timezone.utc)

    correlator.add_ai(create_ai_event(t, process_name="agent-a", pod_name="pod-3"))
    correlator.add_ai(create_ai_event(t, process_name="agent-b", pod_name="pod-3"))

    out = correlator.add_ebpf(create_ebpf_window(t, process_name="agent-b", pod_name="pod-3"))
    assert len(out) == 1
    assert out[0].process_name == "agent-b"
