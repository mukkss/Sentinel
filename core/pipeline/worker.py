"""
Sentinel — Security Worker

The main continuous processing loop. Orchestrates all four pipeline stages:

  ┌─────────────────────────────────────────────────────────────────┐
  │  Stage 1: COLLECTION                                           │
  │  EBPFReader + TelemetryReceiver → raw telemetry streams        │
  │                                                                │
  │  Stage 2: CORRELATION                                          │
  │  EventCorrelator → unified SecurityEvents                      │
  │                                                                │
  │  Stage 3: INFERENCE                                            │
  │  SecurityPipeline → SecurityVerdicts + EnforcementResults      │
  │                                                                │
  │  Stage 4: DISPATCH                                             │
  │  Verdict handlers + Prometheus metrics + structured logging    │
  └─────────────────────────────────────────────────────────────────┘

Each stage is designed to be independently extractable into its own
Kubernetes Deployment or worker process. Communication between stages
uses in-memory queues (current) but can be replaced with Redis Streams,
NATS, or gRPC for distributed deployments.

Lifecycle:
  worker = SecurityWorker()
  worker.add_verdict_handler(log_verdict)
  worker.start()
  # ... runs indefinitely
  worker.stop()
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import replace
from typing import Callable

from config.settings import Settings, get_settings
from ingestion.ebpf_reader import EBPFReader
from ingestion.telemetry_receiver import TelemetryReceiver, TelemetryEvent
from ingestion.correlator import EventCorrelator
from metrics.prometheus import start_metrics_server
from models.events import SecurityEvent
from models.model_downloader import ensure_models
from models.verdict import SecurityVerdict
from pipeline.processor import SecurityPipeline
from pipeline.dispatcher import AlertDispatcher
from utils.logging_utils import setup_logging
from utils.versions import log_versions

logger = logging.getLogger(__name__)


class SecurityWorker:
    """
    Orchestrates the complete Sentinel runtime pipeline.

    Starts three daemon threads:
      - EBPFReader background thread (reads telemetry)
      - TelemetryReceiver HTTP server thread (receives framework telemetry)
      - Worker main loop thread (correlates, scores, dispatches)

    Usage:
        worker = SecurityWorker()
        worker.add_verdict_handler(lambda v: print(v.action))
        worker.start(ebpf_replay=True)   # replay mode for dev
        time.sleep(30)
        worker.stop()
    """

    # How often to flush stale unmatched events from the correlator (seconds)
    _FLUSH_INTERVAL = 5.0

    def __init__(self, settings: Settings | None = None) -> None:
        if settings is None:
            settings = get_settings()
        self._settings = settings

        # Initialize structured logging format
        setup_logging(
            level=self._settings.observability.log_level,
            log_format=self._settings.observability.log_format,
        )
        log_versions()

        # Fetch and verify Hugging Face model files before any engine loads them.
        # The engines must load the verified cache files, not the configured defaults.
        if settings.models.model_provider == "huggingface":
            downloaded = ensure_models(settings.models)
            settings = replace(
                settings,
                models=replace(
                    settings.models,
                    access_model_path=str(downloaded["access_model"]),
                    llm_baseline_path=str(downloaded["llm_baseline"]),
                ),
            )
            self._settings = settings

        self._pipeline    = SecurityPipeline(settings)
        self._ebpf        = EBPFReader(settings)
        self._ai_receiver = TelemetryReceiver(settings)
        self._correlator  = EventCorrelator(settings)
        self._dispatcher  = AlertDispatcher(settings)

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

        # Stats
        self._stats = {
            "events_processed": 0,
            "verdicts_allow":   0,
            "verdicts_review":  0,
            "verdicts_block":   0,
            "errors":           0,
        }

    # ─────────────────────────────────────────────────────────────────
    # Lifecycle
    # ─────────────────────────────────────────────────────────────────

    def start(
        self,
        ebpf_replay: bool = False,
        start_ai_receiver: bool = True,
    ) -> None:
        """
        Start all subsystems.

        Args:
            ebpf_replay:       If True, replay existing CSV data (dev mode).
                               If False, tail CSV or run bpftrace (live mode).
            start_ai_receiver: If True, start the HTTP receiver for AI agent events.
                               Set False if using submit_ai_event() directly.
        """
        logger.info("Starting Sentinel Security Worker")

        # Start Prometheus exporter
        start_metrics_server(self._settings)

        self._stop.clear()
        self._ebpf.start(replay=ebpf_replay)

        if start_ai_receiver:
            self._ai_receiver.start()

        self._thread = threading.Thread(
            target=self._main_loop,
            daemon=True,
            name="sentinel-worker",
        )
        self._thread.start()
        logger.info(
            "Worker started | eBPF source=%s | AI receiver=%s",
            self._settings.ingest.ebpf_source,
            self._ai_receiver.endpoint if start_ai_receiver else "disabled",
        )

    def stop(self) -> None:
        """Signal shutdown and wait for all threads to finish."""
        logger.info("Stopping Sentinel Security Worker")
        self._stop.set()
        self._ebpf.stop()
        self._ai_receiver.stop()

        # Process remaining correlated events
        for event in self._correlator.drain_all():
            self._process_event(event)

        if self._thread:
            self._thread.join(timeout=10.0)
        logger.info("Worker stopped | stats=%s", self._stats)

    def submit_ai_event(self, data: dict) -> None:
        """
        Directly inject an AI event without HTTP (for testing and SDK use).
        Equivalent to the agent POSTing to /events/ai.
        """
        self._ai_receiver.submit_dict(data)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def stats(self) -> dict:
        return dict(self._stats)

    # ─────────────────────────────────────────────────────────────────
    # Main Loop
    # ─────────────────────────────────────────────────────────────────

    def _main_loop(self) -> None:
        """
        Continuously:
          1. Poll eBPF reader for completed windows
          2. Poll AI receiver for new agent events
          3. Feed both into the correlator to produce SecurityEvents
          4. Process each SecurityEvent through the pipeline
          5. Periodically flush stale unmatched events
        """
        last_flush = time.monotonic()
        poll_interval = self._settings.pipeline.worker_poll_interval_seconds

        while not self._stop.is_set():
            produced: list[SecurityEvent] = []

            # ── Poll eBPF windows ─────────────────────────────────────
            window = self._ebpf.get_window(timeout=poll_interval)
            if window:
                produced.extend(self._correlator.add_ebpf(window))

            # ── Poll AI events ────────────────────────────────────────
            ai_event = self._ai_receiver.get_event(timeout=0)
            if ai_event:
                produced.extend(self._correlator.add_ai(ai_event))

            # ── Periodic stale flush ──────────────────────────────────
            now = time.monotonic()
            if now - last_flush >= self._FLUSH_INTERVAL:
                produced.extend(self._correlator.flush_stale())
                last_flush = now

            # ── Pipeline ──────────────────────────────────────────────
            for event in produced:
                self._process_event(event)

            # Auto-stop when eBPF reader finishes (replay mode)
            if not self._ebpf.is_running and self._ebpf.queue_size == 0:
                # Wait a bit for any remaining AI events to correlate
                time.sleep(self._FLUSH_INTERVAL)
                for event in self._correlator.drain_all():
                    self._process_event(event)
                break

    # ─────────────────────────────────────────────────────────────────
    # Event Processing
    # ─────────────────────────────────────────────────────────────────

    def _process_event(self, event: SecurityEvent) -> None:
        """Run one SecurityEvent through the pipeline and dispatch the result."""
        try:
            t0 = time.perf_counter()
            result = self._pipeline.process(event)
            latency = (time.perf_counter() - t0) * 1000

            verdict = result.verdict
            enforcement = result.enforcement

            self._stats["events_processed"] += 1
            self._stats[f"verdicts_{verdict.action.lower()}"] += 1

            if enforcement.was_enforced:
                self._stats["enforced"] = self._stats.get("enforced", 0) + 1

            # Dispatch to Prometheus, logs, and any custom handlers
            self._dispatcher.dispatch(result, latency_ms=latency)
        except Exception as e:
            self._stats["errors"] += 1
            logger.error("Pipeline error for event %s: %s", event.event_id[:8], e)

    def add_handler(self, handler) -> None:
        """Register a custom notification handler with the dispatcher."""
        self._dispatcher.add_handler(handler)


if __name__ == "__main__":
    # When run as a module (e.g. inside Docker), instantiate and start the worker.
    worker = SecurityWorker()
    try:
        worker.start(ebpf_replay=False, start_ai_receiver=True)
        # Keep the main thread alive while daemon threads run
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Received interrupt, shutting down...")
        worker.stop()

