"""Unit tests for ingestion.correlator.EventCorrelator (real code, no I/O)."""

import dataclasses
from datetime import datetime, timedelta, timezone

from config.settings import Settings
from ingestion.ai_event_receiver import AIEvent
from ingestion.ebpf_reader import EBPFWindow
from ingestion.correlator import EventCorrelator

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def make_settings(window_seconds: int = 5) -> Settings:
    settings = Settings()
    settings.pipeline = dataclasses.replace(
        settings.pipeline, correlation_window_seconds=window_seconds
    )
    return settings


def make_window(start: datetime, processes=("python3",)) -> EBPFWindow:
    return EBPFWindow(
        window_id=int(start.timestamp()),
        window_start=start,
        ebpf_read_bytes=100,
        ebpf_send_bytes=300,
        ebpf_total_bytes=400,
        process_count=len(processes),
        event_count=2,
        hour=start.hour,
        outbound_ratio=3.0,
        read_then_send=True,
        processes=list(processes),
    )


def make_ai_event(ts: datetime, pod="rag-bot-7f9", process=None) -> AIEvent:
    return AIEvent(
        event_id="evt-1",
        timestamp=ts,
        agent_name="rag-bot",
        prompt="summarize the payroll table",
        retrieved_chunks=3,
        retrieved_sensitivity=2.0,
        pod_name=pod,
        namespace="default",
        process_name=process,
    )


def test_ai_event_within_window_matches_pending_ebpf_window():
    correlator = EventCorrelator(make_settings(5))
    assert correlator.add_ebpf(make_window(T0)) == []

    matched = correlator.add_ai(make_ai_event(T0 + timedelta(seconds=2)))

    assert len(matched) == 1
    event = matched[0]
    assert event.has_ebpf and event.has_ai_metadata
    assert event.ebpf_send_bytes == 300
    assert event.pod_name == "rag-bot-7f9"
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}


def test_ebpf_window_within_window_matches_pending_ai_event():
    correlator = EventCorrelator(make_settings(5))
    assert correlator.add_ai(make_ai_event(T0)) == []

    matched = correlator.add_ebpf(make_window(T0 + timedelta(seconds=3)))

    assert len(matched) == 1
    assert matched[0].prompt == "summarize the payroll table"
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}


def test_events_exactly_window_apart_still_match():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ebpf(make_window(T0))

    matched = correlator.add_ai(make_ai_event(T0 + timedelta(seconds=5)))

    assert len(matched) == 1


def test_ai_event_outside_window_does_not_match_and_is_held():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ebpf(make_window(T0))

    matched = correlator.add_ai(make_ai_event(T0 + timedelta(seconds=6)))

    assert matched == []
    assert correlator.pending_counts == {"ebpf": 1, "ai": 1}


def test_ebpf_window_outside_window_does_not_match_in_either_direction():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(make_ai_event(T0))

    matched = correlator.add_ebpf(make_window(T0 - timedelta(seconds=6)))

    assert matched == []
    assert correlator.pending_counts == {"ebpf": 1, "ai": 1}


def test_one_ebpf_window_is_consumed_by_only_one_ai_event():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(make_ai_event(T0))
    correlator.add_ai(make_ai_event(T0 + timedelta(seconds=1)))

    matched = correlator.add_ebpf(make_window(T0))

    assert len(matched) == 1
    assert correlator.pending_counts == {"ebpf": 0, "ai": 1}


def test_flush_stale_releases_only_events_older_than_max_age():
    correlator = EventCorrelator(make_settings(5))  # max_age = 15s
    correlator.add_ebpf(make_window(T0))
    correlator.add_ai(make_ai_event(T0 + timedelta(seconds=100)))
    # Age the eBPF window past max_age; the AI event stays fresh.
    correlator._pending_ebpf[0].arrived_at -= 1000

    released = correlator.flush_stale()

    assert len(released) == 1
    assert released[0].has_ebpf and not released[0].has_ai_metadata
    assert correlator.pending_counts == {"ebpf": 0, "ai": 1}


def test_flush_stale_keeps_events_younger_than_three_windows():
    correlator = EventCorrelator(make_settings(5))  # max_age = 15s
    correlator.add_ebpf(make_window(T0))
    correlator._pending_ebpf[0].arrived_at -= 10  # older than one window, younger than max_age

    assert correlator.flush_stale() == []
    assert correlator.pending_counts["ebpf"] == 1


def test_flush_stale_emits_ai_only_event_for_stale_ai():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(make_ai_event(T0))
    correlator._pending_ai[0].arrived_at -= 1000

    released = correlator.flush_stale()

    assert len(released) == 1
    assert released[0].has_ai_metadata and not released[0].has_ebpf
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}


def test_flush_stale_keeps_fresh_events():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ebpf(make_window(T0))

    assert correlator.flush_stale() == []
    assert correlator.pending_counts["ebpf"] == 1


def test_drain_all_releases_every_pending_event_regardless_of_age():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ebpf(make_window(T0))
    correlator.add_ai(make_ai_event(T0 + timedelta(seconds=100)))

    released = correlator.drain_all()

    assert len(released) == 2
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}
