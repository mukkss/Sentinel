"""
Sentinel — eBPF Telemetry Reader

Reads raw eBPF tracepoint events and aggregates them into time-windowed
feature vectors (EBPFWindow) that the security pipeline can score.

Source modes (settings.ingest.ebpf_source):
  "file"       — Tail or replay the CSV written by ebpf_collector.py
  "subprocess" — Run bpftrace directly as a subprocess (requires CAP_BPF)

Design:
  Runs in a background daemon thread. Completed windows are placed in an
  internal queue. Consumer calls get_window(timeout) to receive them.
"""

from __future__ import annotations

import csv
import logging
import queue
import re
import socket
import struct
import subprocess
import threading
import os
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from config.settings import Settings

DEFAULT_EBPF_SOCKET_PATH = "/var/run/sentinel/ebpf.sock"


# Matches bpftrace output from observability/ebpf/data_flow.bt
_BPFTRACE_RE = re.compile(
    r"(READ|SEND|WRITE)\s+process=(\S+)\s+pid=(\d+)\s+bytes=(\d+)"
)


# ─────────────────────────────────────────────────────────────────────
# Data Types
# ─────────────────────────────────────────────────────────────────────

@dataclass
class EBPFRawEvent:
    """A single syscall tracepoint event from bpftrace or the collector CSV."""
    timestamp: datetime
    process: str
    pid: int
    event_type: str       # READ | SEND | WRITE
    bytes_count: int


@dataclass
class EBPFWindow:
    """
    Aggregated feature vector for one time window.
    Schema exactly mirrors access_training_dataset.csv from the training pipeline.
    """
    window_id: int
    window_start: datetime
    ebpf_read_bytes: int = 0
    ebpf_send_bytes: int = 0
    ebpf_total_bytes: int = 0
    process_count: int = 0
    event_count: int = 0
    hour: int = 0
    after_hours: bool = False
    outbound_ratio: float = 0.0
    read_then_send: bool = False
    processes: list[str] = field(default_factory=list)
    # PIDs seen in this window, ordered by bytes moved (top process first).
    # Empty when the source carried no PID.
    pids: list[int] = field(default_factory=list)

    @property
    def is_idle(self) -> bool:
        """Filter idle windows (no read or send) — matches dataset_builder.py logic."""
        return self.ebpf_read_bytes == 0 and self.ebpf_send_bytes == 0


# ─────────────────────────────────────────────────────────────────────
# Internal Window Accumulator
# ─────────────────────────────────────────────────────────────────────

class _WindowBuffer:
    """Accumulates raw events for a single time window before emitting."""

    def __init__(self, window_id: int, window_size_seconds: int) -> None:
        self.window_id = window_id
        self.window_start = datetime.fromtimestamp(
            window_id * window_size_seconds, tz=timezone.utc
        )
        self._read = 0
        self._send = 0
        self._total = 0
        self._processes: set[str] = set()
        self._pid_bytes: dict[int, int] = {}
        self._count = 0

    def add(self, event: EBPFRawEvent) -> None:
        if event.event_type == "READ":
            self._read += event.bytes_count
        elif event.event_type in ("SEND", "WRITE"):
            self._send += event.bytes_count
        self._total += event.bytes_count
        self._processes.add(event.process)
        self._pid_bytes[event.pid] = self._pid_bytes.get(event.pid, 0) + event.bytes_count
        self._count += 1

    def to_window(self) -> EBPFWindow:
        hour = self.window_start.hour
        return EBPFWindow(
            window_id=self.window_id,
            window_start=self.window_start,
            ebpf_read_bytes=self._read,
            ebpf_send_bytes=self._send,
            ebpf_total_bytes=self._total,
            process_count=len(self._processes),
            event_count=self._count,
            hour=hour,
            after_hours=(hour < 6 or hour > 20),
            outbound_ratio=self._send / (self._read + 1),
            read_then_send=(self._read > 0 and self._send > 0),
            processes=sorted(self._processes),
            pids=sorted(self._pid_bytes, key=lambda p: (-self._pid_bytes[p], p)),
        )


# ─────────────────────────────────────────────────────────────────────
# EBPFReader
# ─────────────────────────────────────────────────────────────────────

class EBPFReader:
    """
    Reads eBPF telemetry and produces aggregated EBPFWindows.

    Usage:
        reader = EBPFReader(settings)
        reader.start(replay=True)         # replay CSV for development
        while not done:
            window = reader.get_window()  # blocks up to timeout
            if window:
                correlator.add_ebpf(window)
        reader.stop()
    """

    def __init__(self, settings: Settings) -> None:
        self._window_size = settings.pipeline.ebpf_window_size_seconds
        self._source = settings.ingest.ebpf_source
        self._file_path = Path(settings.ingest.ebpf_file_path)
        self._socket_path = settings.ingest.ebpf_socket_path or DEFAULT_EBPF_SOCKET_PATH

        self._queue: queue.Queue[EBPFWindow] = queue.Queue(maxsize=2000)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._current: _WindowBuffer | None = None

    # ── Public API ────────────────────────────────────────────────────

    @property
    def socket_path(self) -> str:
        """Unix socket path used in binary_socket mode."""
        return self._socket_path

    def start(self, replay: bool = False) -> None:
        """
        Start reading in a background daemon thread.

        Args:
            replay: (file mode only) If True, replay all existing CSV data
                    then stop. If False, tail for new rows continuously.
        """
        self._stop.clear()

        if self._source == "file":
            target, args = self._run_file, (replay,)
        elif self._source == "subprocess":
            target, args = self._run_subprocess, ()
        elif self._source == "binary_socket":
            target, args = self._run_binary_socket, ()
        else:
            raise ValueError(f"Unknown ebpf_source: {self._source!r}")

        self._thread = threading.Thread(
            target=target, args=args, daemon=True, name="ebpf-reader"
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5.0)

    def get_window(self, timeout: float = 0.1) -> EBPFWindow | None:
        """
        Return the next completed (non-idle) EBPFWindow, or None on timeout.
        """
        try:
            while True:
                window = self._queue.get(timeout=timeout)
                if not window.is_idle:
                    return window
        except queue.Empty:
            return None

    def flush_current(self) -> None:
        """Force-complete and emit the in-progress window."""
        if self._current and self._current._count > 0:
            try:
                self._queue.put_nowait(self._current.to_window())
            except queue.Full:
                pass
            self._current = None

    @property
    def queue_size(self) -> int:
        return self._queue.qsize()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ── Raw Event Processing ──────────────────────────────────────────

    def _ingest(self, event: EBPFRawEvent) -> None:
        """Add a raw event to the current window, emitting when window changes."""
        wid = int(event.timestamp.timestamp()) // self._window_size

        if self._current is None:
            self._current = _WindowBuffer(wid, self._window_size)

        if wid != self._current.window_id:
            # Window boundary crossed — emit completed window
            if self._current._count > 0:
                try:
                    self._queue.put_nowait(self._current.to_window())
                except queue.Full:
                    pass  # Backpressure — drop oldest if consumer is too slow
            self._current = _WindowBuffer(wid, self._window_size)

        self._current.add(event)

    # ── Source: File ──────────────────────────────────────────────────

    def _run_file(self, replay: bool) -> None:
        if not self._file_path.exists():
            return

        with open(self._file_path, newline="") as f:
            reader = csv.DictReader(f)

            if not replay:
                f.seek(0, 2)  # Seek to EOF — only process newly appended rows

            for row in self._tail_rows(f, reader, replay):
                if self._stop.is_set():
                    break
                try:
                    event = self._parse_csv_row(row, reader.line_num)
                    if event:
                        self._ingest(event)
                except Exception as e:  # one bad row must never kill the reader thread
                    logging.warning(
                        "Skipping eBPF CSV line %d: unexpected error: %s",
                        reader.line_num, e,
                    )

        self.flush_current()

        self.flush_current()

    def _tail_rows(
        self,
        f,
        reader: csv.DictReader,
        replay: bool,
    ) -> Iterator[dict]:
        while not self._stop.is_set():
            row = next(reader, None)
            if row is not None:
                yield row
            elif replay:
                break
            else:
                time.sleep(0.05)  # Poll for new rows at 20 Hz

    def _parse_csv_row(self, row: dict, line_num: int | None = None) -> EBPFRawEvent | None:
        try:
            ts_str = row["timestamp"]
            # Handle both naive and aware ISO timestamps
            ts = datetime.fromisoformat(ts_str)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return EBPFRawEvent(
                timestamp=ts,
                process=row["process"],
                pid=int(row["pid"]),
                event_type=row["event_type"],
                bytes_count=int(row["bytes"]),
            )
        except (KeyError, TypeError, ValueError) as e:
            # TypeError: a short row yields None for missing trailing fields
            logging.warning(
                "Skipping malformed eBPF CSV line %s: %s",
                line_num if line_num is not None else "?", e,
            )
            return None

    # ── Source: Subprocess (bpftrace) ─────────────────────────────────

    def _run_subprocess(self) -> None:
        """Launch bpftrace and parse its stdout. Requires CAP_BPF or root."""
        bt_script = str(
            Path(__file__).resolve().parents[2]
            / "observability" / "ebpf" / "data_flow.bt"
        )
        proc = subprocess.Popen(
            ["sudo", "bpftrace", bt_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            for line in proc.stdout:
                if self._stop.is_set():
                    break
                event = self._parse_bpftrace_line(line.strip())
                if event:
                    self._ingest(event)
        finally:
            proc.terminate()
            self.flush_current()

    def _parse_bpftrace_line(self, line: str) -> EBPFRawEvent | None:
        m = _BPFTRACE_RE.search(line)
        if not m:
            return None
        event_type, process, pid, bytes_str = m.groups()
        return EBPFRawEvent(
            timestamp=datetime.now(timezone.utc),
            process=process,
            pid=int(pid),
            event_type=event_type,
            bytes_count=int(bytes_str),
        )

    # ── Source: Binary Socket (Native libbpf C++) ─────────────────────

    def _run_binary_socket(self) -> None:
        """
        Listen on the Unix Domain Socket for packed binary C-structs 
        sent from the native C++ libbpf loader.
        """
        socket_path = self.socket_path
        struct_format = "<QII16sB"
        struct_size = struct.calcsize(struct_format)

        # Make sure directory exists, clean up old socket
        os.makedirs(os.path.dirname(socket_path), exist_ok=True)
        if os.path.exists(socket_path):
            try:
                os.remove(socket_path)
            except OSError:
                pass

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.settimeout(1.0)
            server.bind(socket_path)
            server.listen(1)
            
            while not self._stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                with conn:
                    conn.settimeout(1.0)
                    while not self._stop.is_set():
                        try:
                            data = conn.recv(struct_size)
                            if not data:
                                break  # Client disconnected
                            if len(data) < struct_size:
                                continue
                            
                            ts, pid, bytes_val, comm_raw, event_type = struct.unpack(struct_format, data)
                            comm = comm_raw.decode('utf-8').rstrip('\x00')
                            
                            type_map = {0: "READ", 1: "WRITE", 2: "SEND"}
                            ev_type_str = type_map.get(event_type, "UNKNOWN")
                            
                            event = EBPFRawEvent(
                                timestamp=datetime.fromtimestamp(ts / 1e9, tz=timezone.utc),
                                process=comm,
                                pid=pid,
                                event_type=ev_type_str,
                                bytes_count=bytes_val
                            )
                            self._ingest(event)
                        except socket.timeout:
                            continue
                        except Exception as e:
                            logging.error(f"Binary socket error: {e}")
                            break
            
            self.flush_current()
