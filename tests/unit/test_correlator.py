import pytest
import time
from datetime import datetime, timezone

from config.settings import Settings
from ingestion.correlator import EventCorrelator
from ingestion.ebpf_reader import EBPFWindow
from ingestion.telemetry_receiver import TelemetryEvent

@pytest.fixture
def correlator():
    settings = Settings()
    corr = EventCorrelator(settings)
    # Override internals for fast deterministic tests
    corr._window_seconds = 1
    corr._max_age = 3.0
    return corr

def create_ebpf_window(ts_sec: int, processes: list[str]) -> EBPFWindow:
    return EBPFWindow(
        window_id=ts_sec,
        window_start=datetime.fromtimestamp(ts_sec, tz=timezone.utc),
        ebpf_read_bytes=1000,
        ebpf_send_bytes=500,
        ebpf_total_bytes=1500,
        processes=processes
    )

def create_ai_event(ts_sec: float, process_name: str = None, pod_name: str = None) -> TelemetryEvent:
    return TelemetryEvent(
        event_id="test-id",
        timestamp=datetime.fromtimestamp(ts_sec, tz=timezone.utc),
        process_name=process_name,
        pod_name=pod_name,
        prompt="test prompt"
    )

def test_add_ebpf_no_match(correlator):
    """eBPF event without matching AI event should be pending."""
    window = create_ebpf_window(100, ["python3"])
    
    events = correlator.add_ebpf(window)
    assert len(events) == 0
    assert correlator.pending_counts["ebpf"] == 1
    assert correlator.pending_counts["ai"] == 0

def test_add_ai_no_match(correlator):
    """AI event without matching eBPF event should be pending."""
    ai_event = create_ai_event(100.5, process_name="python3")
    
    events = correlator.add_ai(ai_event)
    assert len(events) == 0
    assert correlator.pending_counts["ai"] == 1

def test_correlation_by_time_and_name(correlator):
    """Events within correlation window with matching names should correlate."""
    # 1. AI event arrives first
    ai_event = create_ai_event(100.5, process_name="agent-worker")
    events = correlator.add_ai(ai_event)
    assert len(events) == 0
    
    # 2. eBPF window arrives (covers time 100)
    window = create_ebpf_window(100, ["bash", "agent-worker", "curl"])
    events = correlator.add_ebpf(window)
    
    # 3. Should immediately produce a correlated event
    assert len(events) == 1
    assert correlator.pending_counts["ebpf"] == 0
    assert correlator.pending_counts["ai"] == 0
    
    sec_event = events[0]
    assert sec_event.has_ai_metadata
    assert sec_event.has_ebpf
    assert sec_event.process_name == "agent-worker"
    assert sec_event.prompt == "test prompt"
    assert sec_event.ebpf_read_bytes == 1000

def test_correlation_out_of_window(correlator):
    """Events too far apart in time should not correlate."""
    ai_event = create_ai_event(105.5, process_name="python3") # Time 105.5
    correlator.add_ai(ai_event)
    
    window = create_ebpf_window(100, ["python3"]) # Time 100
    events = correlator.add_ebpf(window)
    
    assert len(events) == 0
    assert correlator.pending_counts["ai"] == 1
    assert correlator.pending_counts["ebpf"] == 1

def test_flush_stale(correlator, monkeypatch):
    """Stale events should be flushed as single-source SecurityEvents."""
    # Add an AI event
    ai_event = create_ai_event(100.0, process_name="agent")
    correlator.add_ai(ai_event)
    
    # Fast forward time to exceed max_age (which is window * 3 = 3.0)
    # The ai_event arrived at time.monotonic() inside add_ai(), 
    # we just need mock_monotonic to return a time definitively in the future.
    original_monotonic = time.monotonic
    def mock_monotonic():
        return original_monotonic() + 10.0
    monkeypatch.setattr(time, "monotonic", mock_monotonic)
    
    # Flush should release the single-source AI event
    released = correlator.flush_stale()
    
    assert len(released) == 1
    sec_event = released[0]
    assert sec_event.has_ai_metadata
    assert not sec_event.has_ebpf
    assert correlator.pending_counts["ai"] == 0
