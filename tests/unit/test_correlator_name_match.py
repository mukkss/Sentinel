"""Unit tests for name-aware eBPF <-> AI event matching in EventCorrelator."""

import dataclasses
from datetime import datetime, timedelta, timezone

from config.settings import Settings
from ingestion.ai_event_receiver import AIEvent
from ingestion.correlator import EventCorrelator
from ingestion.ebpf_reader import EBPFWindow

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def make_settings(window_seconds: int = 5) -> Settings:
    settings = Settings()
    settings.pipeline = dataclasses.replace(
        settings.pipeline, correlation_window_seconds=window_seconds
    )
    return settings


def make_window(start: datetime, processes) -> EBPFWindow:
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


def make_ai_event(
    ts: datetime,
    event_id: str,
    agent_name: str | None,
    process_name: str | None,
) -> AIEvent:
    return AIEvent(
        event_id=event_id,
        timestamp=ts,
        agent_name=agent_name,
        prompt="summarize the payroll table",
        pod_name="pod-3",
        namespace="default",
        process_name=process_name,
    )


def test_window_pairs_with_the_ai_event_whose_process_name_matches():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(make_ai_event(T0, "evt-a", "agent-a", "agent-a"))
    correlator.add_ai(make_ai_event(T0, "evt-b", "agent-b", "agent-b"))

    matched = correlator.add_ebpf(make_window(T0, ["agent-b", "pod-3"]))

    assert len(matched) == 1
    assert matched[0].process_name == "agent-b"
    assert matched[0].agent_name == "agent-b"
    # agent-a stays pending for its own window
    assert correlator.pending_counts == {"ebpf": 0, "ai": 1}


def test_window_without_process_info_still_pairs_by_time():
    correlator = EventCorrelator(make_settings(5))
    assert correlator.add_ebpf(make_window(T0, [])) == []

    matched = correlator.add_ai(make_ai_event(T0, "evt-a", "agent-a", "agent-a"))

    assert len(matched) == 1
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}


def test_ai_event_without_agent_name_still_pairs_by_time():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ebpf(make_window(T0, ["agent-b"]))

    matched = correlator.add_ai(make_ai_event(T0, "evt-anon", None, "agent-a"))

    assert len(matched) == 1
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}


def test_process_mismatch_with_no_other_candidate_is_not_paired():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(make_ai_event(T0, "evt-a", "agent-a", "agent-a"))

    matched = correlator.add_ebpf(make_window(T0, ["agent-b"]))

    assert matched == []
    assert correlator.pending_counts == {"ebpf": 1, "ai": 1}


def test_ai_name_longer_than_kernel_comm_pairs_with_truncated_window_name():
    # eBPF comm is capped at 15 characters by the kernel.
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(
        make_ai_event(T0, "evt-long", "very-long-agent-name", "very-long-agent-name")
    )

    matched = correlator.add_ebpf(make_window(T0, ["very-long-agent"]))

    assert len(matched) == 1
    assert correlator.pending_counts == {"ebpf": 0, "ai": 0}


def test_distinct_short_names_still_do_not_pair():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(make_ai_event(T0, "evt-a", "agent-a", "agent-a"))

    matched = correlator.add_ebpf(make_window(T0, ["agent-b"]))

    assert matched == []


def test_name_match_is_case_insensitive_after_truncation():
    correlator = EventCorrelator(make_settings(5))
    correlator.add_ai(
        make_ai_event(T0, "evt-long", "Very-Long-Agent-Name", "Very-Long-Agent-Name")
    )

    matched = correlator.add_ebpf(make_window(T0, ["VERY-LONG-AGENT"]))

    assert len(matched) == 1
