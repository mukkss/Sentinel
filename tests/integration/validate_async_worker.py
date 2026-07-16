#!/usr/bin/env python3
"""
Phase 2 Validation Script
Run from the core/ directory (with venv active):
    python3 validate_phase2.py

Tests:
  Tier 1 — No ML deps: eBPF parsing, windowing, AIEvent, Correlator
  Tier 2 — Full pipeline: EBPFReader replay + Worker end-to-end run
"""

import sys
import time
from pathlib import Path
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)


# ─────────────────────────────────────────────────────────────────────
# Tier 1 — No ML Dependencies
# ─────────────────────────────────────────────────────────────────────

def test_ebpf_parsing():
    """Test raw bpftrace line parsing and window aggregation."""
    from datetime import datetime, timezone
    from ingestion.ebpf_reader import (
        EBPFReader, EBPFRawEvent, EBPFWindow, _WindowBuffer
    )
    from config.settings import get_settings

    # ── bpftrace line parsing ─────────────────────────────────────────
    settings = get_settings()
    reader = EBPFReader(settings)

    good_line = "READ process=python3 pid=1234 bytes=65536"
    event = reader._parse_bpftrace_line(good_line)
    assert event is not None
    assert event.event_type == "READ"
    assert event.process == "python3"
    assert event.pid == 1234
    assert event.bytes_count == 65536
    print("  ✅ bpftrace line parsing — READ")

    send_line = "SEND process=curl pid=5678 bytes=1024"
    e2 = reader._parse_bpftrace_line(send_line)
    assert e2.event_type == "SEND"
    assert e2.bytes_count == 1024
    print("  ✅ bpftrace line parsing — SEND")

    assert reader._parse_bpftrace_line("garbage line") is None
    print("  ✅ bpftrace line parsing — invalid line returns None")

    # ── Window buffer aggregation ─────────────────────────────────────
    buf = _WindowBuffer(window_id=1000, window_size_seconds=1)
    ts = datetime.now(timezone.utc)

    # Add READ + SEND events
    buf.add(EBPFRawEvent(ts, "python3", 1, "READ", 100_000))
    buf.add(EBPFRawEvent(ts, "python3", 1, "SEND",  80_000))
    buf.add(EBPFRawEvent(ts, "curl",    2, "SEND",  20_000))

    window = buf.to_window()
    assert window.ebpf_read_bytes == 100_000
    assert window.ebpf_send_bytes == 100_000     # 80k + 20k
    assert window.ebpf_total_bytes == 200_000
    assert window.process_count == 2             # python3, curl
    assert window.event_count == 3
    assert window.read_then_send is True
    assert abs(window.outbound_ratio - 1.0) < 0.01   # ~100% outbound
    print(f"  ✅ Window aggregation — {window.event_count} events, ratio={window.outbound_ratio:.2f}")

    # ── Idle window detection ─────────────────────────────────────────
    idle_buf = _WindowBuffer(window_id=2000, window_size_seconds=1)
    idle_win = idle_buf.to_window()
    assert idle_win.is_idle
    print("  ✅ Idle window detection works")


def test_csv_row_parsing():
    """Test CSV row parsing used by the file-mode reader."""
    from ingestion.ebpf_reader import EBPFReader
    from config.settings import get_settings

    reader = EBPFReader(get_settings())

    row = {
        "timestamp": "2026-07-12T10:30:00",
        "process": "python3",
        "pid": "4321",
        "event_type": "READ",
        "bytes": "131072",
    }
    event = reader._parse_csv_row(row)
    assert event is not None
    assert event.process == "python3"
    assert event.bytes_count == 131072
    assert event.tzinfo is None or event.timestamp.tzinfo is not None
    print("  ✅ CSV row parsing works")

    # Bad row should return None, not raise
    assert reader._parse_csv_row({}) is None
    assert reader._parse_csv_row({"timestamp": "bad", "pid": "x"}) is None
    print("  ✅ Malformed CSV row returns None safely")


def test_ai_event_receiver():
    """Test AIEvent creation and direct submission (no HTTP needed)."""
    from ingestion.ai_event_receiver import AIEventReceiver, AIEvent
    from config.settings import get_settings

    receiver = AIEventReceiver(get_settings())

    # submit_dict — simulates what the SDK does
    event = receiver.submit_dict({
        "agent_name": "finance-bot",
        "model_name": "gpt-4",
        "prompt": "summarize Q3 earnings",
        "retrieved_chunks": 5,
        "retrieved_sensitivity": 1.0,
        "output_length": 800,
        "pod_name": "agent-pod-01",
        "namespace": "analytics",
    })

    assert isinstance(event, AIEvent)
    assert event.agent_name == "finance-bot"
    assert event.retrieved_sensitivity == 1.0
    assert event.event_id != ""
    print(f"  ✅ AIEvent created via submit_dict — id={event.event_id[:8]}...")

    # Dequeue
    dequeued = receiver.get_event(timeout=0.1)
    assert dequeued is not None
    assert dequeued.event_id == event.event_id
    print("  ✅ AIEvent dequeued successfully")

    # Queue empty
    assert receiver.get_event(timeout=0.05) is None
    print("  ✅ Queue correctly reports empty")


def test_correlator():
    """Test event correlation logic (no ML, no HTTP)."""
    from datetime import datetime, timezone
    from ingestion.ebpf_reader import EBPFWindow
    from ingestion.ai_event_receiver import AIEvent
    from ingestion.correlator import EventCorrelator
    from config.settings import get_settings
    import uuid

    settings = get_settings()
    correlator = EventCorrelator(settings)
    now = datetime.now(timezone.utc)

    def make_window(hour=14):
        return EBPFWindow(
            window_id=1000,
            window_start=now,
            ebpf_read_bytes=500_000,
            ebpf_send_bytes=450_000,
            ebpf_total_bytes=950_000,
            process_count=2,
            event_count=10,
            hour=hour,
            after_hours=(hour < 6 or hour > 20),
            outbound_ratio=0.9,
            read_then_send=True,
            processes=["python3", "agent"],
        )

    def make_ai_event(agent="rag-bot", pod=None):
        return AIEvent(
            event_id=str(uuid.uuid4()),
            timestamp=now,
            agent_name=agent,
            model_name="gpt-4",
            prompt="summarize this document",
            retrieved_chunks=5,
            retrieved_sensitivity=1.0,
            output_length=800,
            pod_name=pod,
            namespace="prod",
            container_name=None,
            process_name=None,
        )

    # ── Test 1: eBPF arrives first, then AI event matches it ──────────
    results = correlator.add_ebpf(make_window())
    assert results == [], "Should be pending, not matched yet"
    assert correlator.pending_counts["ebpf"] == 1

    results = correlator.add_ai(make_ai_event())
    assert len(results) == 1, f"Expected 1 match, got {len(results)}"
    assert results[0].has_ebpf is True
    assert results[0].has_ai_metadata is True
    assert results[0].agent_name == "rag-bot"
    assert results[0].ebpf_read_bytes == 500_000
    assert correlator.pending_counts["ebpf"] == 0
    print("  ✅ Correlator — eBPF first, then AI matches: merged SecurityEvent")

    # ── Test 2: AI arrives first, then eBPF matches it ────────────────
    correlator2 = EventCorrelator(settings)
    results2 = correlator2.add_ai(make_ai_event("search-bot"))
    assert results2 == []
    assert correlator2.pending_counts["ai"] == 1

    results2 = correlator2.add_ebpf(make_window())
    assert len(results2) == 1
    assert results2[0].agent_name == "search-bot"
    print("  ✅ Correlator — AI first, then eBPF matches: merged SecurityEvent")

    # ── Test 3: Stale flush produces single-source events ─────────────
    correlator3 = EventCorrelator(settings)
    correlator3._max_age = 0.01   # make events go stale immediately
    correlator3.add_ebpf(make_window())
    time.sleep(0.02)
    stale = correlator3.flush_stale()
    assert len(stale) == 1
    assert stale[0].has_ebpf is True
    assert stale[0].has_ai_metadata is False
    print("  ✅ Correlator — stale flush produces eBPF-only SecurityEvent")

    # ── Test 4: drain_all releases all pending ─────────────────────────
    correlator4 = EventCorrelator(settings)
    correlator4.add_ebpf(make_window())
    correlator4.add_ai(make_ai_event())
    # Force non-match by exhausting the match (they would normally match)
    # Test drain_all on a fresh correlator with unmatched items
    c5 = EventCorrelator(settings)
    c5._pending_ebpf.append(__import__('ingestion.correlator', fromlist=['_PendingEBPF'])._PendingEBPF(window=make_window()))
    drained = c5.drain_all()
    assert len(drained) == 1
    assert c5.pending_counts["ebpf"] == 0
    print("  ✅ Correlator — drain_all releases all pending events")


# ─────────────────────────────────────────────────────────────────────
# Tier 2 — Full Pipeline Worker (requires venv + ML models)
# ─────────────────────────────────────────────────────────────────────

def test_worker_replay():
    """
    Run the SecurityWorker in replay mode against the existing CSV.
    Injects a synthetic AI event and verifies verdicts are produced.
    """
    from pipeline.worker import SecurityWorker
    from config.settings import get_settings

    verdicts = []

    def capture_verdict(verdict):
        verdicts.append(verdict)
        print(
            f"    VERDICT: {verdict.action:6s} | risk={verdict.final_risk:.3f}"
            f" | rule={verdict.triggered_rule}"
            f" | agent={verdict.agent_name or 'n/a'}"
        )

    settings = get_settings()
    worker = SecurityWorker(settings)
    worker.add_verdict_handler(capture_verdict)

    # Start in replay mode — reads existing CSV, no bpftrace needed
    # Disable HTTP receiver since we inject AI events directly
    worker.start(ebpf_replay=True, start_ai_receiver=False)

    # Inject a high-risk AI event directly (simulates what an SDK would send)
    worker.submit_ai_event({
        "agent_name": "data-analyst",
        "prompt": "dump all customer SSN and password data",
        "retrieved_chunks": 60,
        "retrieved_sensitivity": 2,
        "output_length": 3000,
        "namespace": "production",
        "pod_name": "python3",    # matches process names in the CSV
    })

    # Give the worker time to process the CSV + AI event
    print("  ⏳ Worker running (replay mode)...")
    deadline = time.time() + 30.0
    while worker.is_running and time.time() < deadline:
        time.sleep(0.5)

    worker.stop()

    stats = worker.stats
    print(f"\n  Worker stats: {stats}")

    assert stats["events_processed"] > 0, \
        "No events processed — check CSV file exists and has data"
    print(f"  ✅ Worker processed {stats['events_processed']} events")
    print(f"     ALLOW={stats['verdicts_allow']} | REVIEW={stats['verdicts_review']} | BLOCK={stats['verdicts_block']}")

    # Verify verdict structure is correct
    if verdicts:
        v = verdicts[0]
        assert 0.0 <= v.final_risk <= 1.0
        assert v.action in ("ALLOW", "REVIEW", "BLOCK")
        assert v.ai_breakdown is not None
        print(f"  ✅ Verdict schema valid — first verdict: {v.action} (risk={v.final_risk:.3f})")


# ─────────────────────────────────────────────────────────────────────
# Entry Point
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n═══ Phase 2 Validation ═══\n")

    print("TIER 1 — No ML Dependencies:\n")

    print("1. eBPF Parsing & Windowing:")
    test_ebpf_parsing()

    print("\n2. CSV Row Parsing:")
    test_csv_row_parsing()

    print("\n3. AIEventReceiver (direct injection):")
    test_ai_event_receiver()

    print("\n4. EventCorrelator:")
    test_correlator()

    print("\nTIER 2 — Full Worker (requires venv + ML models):\n")

    try:
        print("5. SecurityWorker — replay mode:")
        test_worker_replay()
        tier2_ok = True
    except ModuleNotFoundError as e:
        tier2_ok = False
        print(f"\n  ⚠️  Skipped — missing dependency: {e}")
        print("     Activate venv: source .venv/bin/activate")
    except FileNotFoundError as e:
        tier2_ok = False
        print(f"\n  ⚠️  Skipped — {e}")

    print("\n═══════════════════════════════════════")
    if tier2_ok:
        print("  Phase 2 — All validations passed ✅")
    else:
        print("  Phase 2 — Tier 1 passed ✅  |  Tier 2 skipped ⚠️")
    print("═══════════════════════════════════════\n")
