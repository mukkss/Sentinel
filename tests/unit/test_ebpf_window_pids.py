"""EBPFWindow must record which PIDs produced the events it aggregates."""

from datetime import datetime, timezone

from ingestion.ebpf_reader import EBPFRawEvent, _WindowBuffer

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_window_records_pids_of_events_it_aggregates():
    buf = _WindowBuffer(window_id=int(T0.timestamp()) // 5, window_size_seconds=5)
    buf.add(EBPFRawEvent(timestamp=T0, process="python3", pid=4242, event_type="READ", bytes_count=100))
    buf.add(EBPFRawEvent(timestamp=T0, process="curl", pid=4243, event_type="SEND", bytes_count=300))

    window = buf.to_window()

    assert set(window.pids) == {4242, 4243}
