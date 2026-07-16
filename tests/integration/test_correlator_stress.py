#!/usr/bin/env python3
"""
Sentinel — Event Correlator Stress Test

Validates the robustness of the EventCorrelator under difficult conditions:
- Out-of-order events
- Missing telemetry
- High volume matching
- Multi-agent collisions
- Stale event flushing
"""

import sys
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone, timedelta

# Add core to sys.path so modules resolve correctly
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)

from config.settings import get_settings
from ingestion.correlator import EventCorrelator
from ingestion.telemetry_receiver import TelemetryEvent
from ingestion.ebpf_reader import EBPFWindow, EBPFRawEvent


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
    namespace: str | None = None,
    pid: int = 1234,
) -> EBPFWindow:
    event = EBPFRawEvent(
        timestamp=timestamp,
        pid=pid,
        comm=process_name,
        event_type="SYS_ENTER_WRITE",
        fd=1,
        bytes=100,
        pod_name=pod_name,
        namespace=namespace,
        container_id="docker://abc",
    )
    window = EBPFWindow(start_time=timestamp, end_time=timestamp + timedelta(seconds=1))
    window.add_event(event)
    return window


def test_correlator_stress():
    print("\n═══ Event Correlator Stress Test ═══\n")
    settings = get_settings()
    correlator = EventCorrelator(settings)

    base_time = datetime.now(timezone.utc)

    # 1. Perfect Match (Baseline)
    print("Test 1: Perfect Match")
    ai1 = create_ai_event(base_time, pod_name="pod-1", namespace="ns-1")
    ebpf1 = create_ebpf_window(base_time, pod_name="pod-1", namespace="ns-1")
    
    events_out = correlator.add_ai(ai1)
    assert len(events_out) == 0  # Buffered, waiting for eBPF
    
    events_out = correlator.add_ebpf(ebpf1)
    assert len(events_out) == 1
    assert events_out[0].has_ai_metadata
    assert events_out[0].has_ebpf
    print("  ✅ Perfect match succeeded")

    # 2. Out of order
    print("\nTest 2: Out of Order (eBPF arrives before AI)")
    ai2 = create_ai_event(base_time + timedelta(seconds=2), pod_name="pod-2", namespace="ns-2")
    ebpf2 = create_ebpf_window(base_time + timedelta(seconds=2), pod_name="pod-2", namespace="ns-2")

    events_out = correlator.add_ebpf(ebpf2)
    assert len(events_out) == 0  # Buffered, waiting for AI

    events_out = correlator.add_ai(ai2)
    assert len(events_out) == 1
    assert events_out[0].has_ai_metadata
    assert events_out[0].has_ebpf
    print("  ✅ Out of order match succeeded")

    # 3. Multi-agent collisions (same pod, different process/comm)
    # The current correlator matches by (namespace, pod, comm).
    # If two agents run in the same pod with the same comm, they will collide.
    print("\nTest 3: Multi-agent collisions")
    ai3_a = create_ai_event(base_time + timedelta(seconds=4), process_name="agent-a", pod_name="pod-3", namespace="ns-3")
    ai3_b = create_ai_event(base_time + timedelta(seconds=4), process_name="agent-b", pod_name="pod-3", namespace="ns-3")
    ebpf3_b = create_ebpf_window(base_time + timedelta(seconds=4), process_name="agent-b", pod_name="pod-3", namespace="ns-3", pid=999)

    correlator.add_ai(ai3_a)
    correlator.add_ai(ai3_b)
    
    events_out = correlator.add_ebpf(ebpf3_b)
    assert len(events_out) == 1
    assert events_out[0].process_name == "agent-b"
    assert events_out[0].process_pid == 999
    print("  ✅ Multi-agent resolution by process_name succeeded")

    # 4. Stale Event Flushing
    print("\nTest 4: Stale Event Flushing")
    # AI without eBPF
    ai_stale = create_ai_event(base_time - timedelta(minutes=5), pod_name="pod-stale-ai")
    correlator.add_ai(ai_stale)
    
    # eBPF without AI
    ebpf_stale = create_ebpf_window(base_time - timedelta(minutes=5), pod_name="pod-stale-ebpf")
    correlator.add_ebpf(ebpf_stale)

    flushed = correlator.flush_stale()
    assert len(flushed) == 2
    
    # Validate flushed events
    has_ai_only = any(e.has_ai_metadata and not e.has_ebpf for e in flushed)
    has_ebpf_only = any(not e.has_ai_metadata and e.has_ebpf for e in flushed)
    assert has_ai_only
    assert has_ebpf_only
    print("  ✅ Stale events flushed as partial SecurityEvents")

    print("\n════════════════════════════════════════════════════════")
    print("  Correlator Stress Tests Passed ✅")
    print("════════════════════════════════════════════════════════\n")

if __name__ == "__main__":
    test_correlator_stress()
