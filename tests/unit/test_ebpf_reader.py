"""Unit tests for ingestion.ebpf_reader.

Parsing is exercised on real rows. File replay uses tmp_path CSV files only.
"""

import csv
import dataclasses
import io
from datetime import datetime, timezone

import pytest

from config.settings import Settings
from ingestion.ebpf_reader import EBPFReader

CSV_HEADER = ["timestamp", "process", "pid", "event_type", "bytes"]
SAMPLE_ROW = {
    "timestamp": "2026-01-01T12:00:00.250000+00:00",
    "process": "python3",
    "pid": "4242",
    "event_type": "SEND",
    "bytes": "4096",
}


def make_reader(csv_path=None, source="file") -> EBPFReader:
    settings = Settings()
    settings.ingest = dataclasses.replace(
        settings.ingest,
        ebpf_source=source,
        ebpf_file_path=str(csv_path) if csv_path else "",
    )
    settings.pipeline = dataclasses.replace(settings.pipeline, ebpf_window_size_seconds=1)
    return EBPFReader(settings)


def _row_dict(line: str) -> dict:
    """Parse one CSV line exactly as the file reader does (DictReader)."""
    return next(csv.DictReader(io.StringIO("\n".join([",".join(CSV_HEADER), line]))))


# ── Line parsing ────────────────────────────────────────────────────

def test_csv_sample_row_parses_to_expected_fields():
    reader = make_reader()

    event = reader._parse_csv_row(SAMPLE_ROW)

    assert event is not None
    assert event.process == "python3"
    assert event.pid == 4242
    assert event.event_type == "SEND"
    assert event.bytes_count == 4096
    assert event.timestamp == datetime(2026, 1, 1, 12, 0, 0, 250000, tzinfo=timezone.utc)


def test_csv_timestamp_without_offset_is_treated_as_utc():
    reader = make_reader()
    row = dict(SAMPLE_ROW, timestamp="2026-01-01T12:00:00")

    event = reader._parse_csv_row(row)

    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset().total_seconds() == 0


def test_csv_line_read_through_dictreader_parses():
    reader = make_reader()
    row = _row_dict("2026-01-01T12:00:00+00:00,nginx,77,READ,512")

    event = reader._parse_csv_row(row)

    assert (event.process, event.pid, event.event_type, event.bytes_count) == ("nginx", 77, "READ", 512)


@pytest.mark.parametrize("bad_row", [
    {**SAMPLE_ROW, "bytes": "not-a-number"},
    {**SAMPLE_ROW, "pid": "abc"},
    {**SAMPLE_ROW, "timestamp": "yesterday-ish"},
    {k: v for k, v in SAMPLE_ROW.items() if k != "pid"},   # missing column
])
def test_malformed_csv_row_is_skipped_not_raised(bad_row):
    reader = make_reader()

    assert reader._parse_csv_row(bad_row) is None


def test_bpftrace_line_parses_read_event():
    reader = make_reader(source="subprocess")

    event = reader._parse_bpftrace_line("READ process=python3 pid=4242 bytes=512")

    assert event is not None
    assert (event.event_type, event.process, event.pid, event.bytes_count) == ("READ", "python3", 4242, 512)


def test_bpftrace_non_matching_line_returns_none():
    reader = make_reader(source="subprocess")

    assert reader._parse_bpftrace_line("Attaching 3 probes...") is None
    assert reader._parse_bpftrace_line("READ process=x pid=abc bytes=1") is None


# ── File replay produces aggregated windows ─────────────────────────

def _write_csv(path, rows):
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADER)
        writer.writerows(rows)


def test_replay_aggregates_same_second_events_into_one_window(tmp_path):
    csv_path = tmp_path / "raw.csv"
    _write_csv(csv_path, [
        ["2026-01-01T12:00:00.100+00:00", "python3", "4242", "READ", "100"],
        ["2026-01-01T12:00:00.600+00:00", "python3", "4242", "SEND", "300"],
    ])
    reader = make_reader(csv_path)

    reader.start(replay=True)
    window = reader.get_window(timeout=2.0)
    reader.stop()

    assert window is not None
    assert window.ebpf_read_bytes == 100
    assert window.ebpf_send_bytes == 300
    assert window.ebpf_total_bytes == 400
    assert window.event_count == 2
    assert window.process_count == 1
    assert window.read_then_send is True
    assert window.outbound_ratio == pytest.approx(300 / 101)


def test_replay_skips_malformed_rows_and_keeps_good_ones(tmp_path):
    csv_path = tmp_path / "raw.csv"
    _write_csv(csv_path, [
        ["2026-01-01T12:00:00+00:00", "python3", "4242", "READ", "not-a-number"],
        ["2026-01-01T12:00:00+00:00", "python3", "4242", "SEND", "250"],
    ])
    reader = make_reader(csv_path)

    reader.start(replay=True)
    window = reader.get_window(timeout=2.0)
    reader.stop()

    assert window is not None
    assert window.ebpf_send_bytes == 250
    assert window.event_count == 1


def test_replay_of_short_row_does_not_crash_reader_thread(tmp_path):
    """A row missing trailing columns must be skipped like other malformed rows.

    DictReader fills missing fields with None, and int(None) raises TypeError,
    which _parse_csv_row does not catch. The reader thread then dies and the
    good row after it is never emitted.
    """
    csv_path = tmp_path / "raw.csv"
    csv_path.write_text(
        ",".join(CSV_HEADER) + "\n"
        "2026-01-01T12:00:00+00:00,python3,4242,READ\n"          # bytes column missing
        "2026-01-01T12:00:00+00:00,python3,4242,SEND,250\n"
    )
    reader = make_reader(csv_path)

    reader.start(replay=True)
    window = reader.get_window(timeout=2.0)
    reader.stop()

    assert window is not None
    assert window.ebpf_send_bytes == 250


def test_csv_row_with_extra_unknown_columns_still_parses(tmp_path):
    """Extra trailing columns beyond the header must be ignored, not break parsing.

    DictReader stores surplus values under the None key; the parser reads only
    the named columns, so the event must come out identical to a clean row.
    """
    csv_path = tmp_path / "raw.csv"
    csv_path.write_text(
        ",".join(CSV_HEADER) + ",extra_col\n"
        "2026-01-01T12:00:00+00:00,python3,4242,SEND,250,unexpected\n"
    )
    reader = make_reader(csv_path)

    with open(csv_path, newline="") as f:
        row = next(csv.DictReader(f))
    event = reader._parse_csv_row(row)

    assert event is not None
    assert event.process == "python3"
    assert event.pid == 4242
    assert event.event_type == "SEND"
    assert event.bytes_count == 250
