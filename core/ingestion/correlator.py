"""
Sentinel — Event Correlator

Joins eBPF telemetry windows with AI agent events to produce
unified SecurityEvents for the security pipeline.

Correlation strategy (in priority order):
  1. Pod/process name match  — most precise; used when both sources report names
  2. Time window overlap     — events within correlation_window_seconds of each other
  3. Fallback                — create single-source SecurityEvent with available data

Unmatched events are held in pending buffers and flushed after max_age_seconds
to prevent memory growth when one source produces more events than the other.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from config.settings import Settings
from ingestion.ebpf_reader import EBPFWindow
from ingestion.ai_event_receiver import AIEvent
from models.events import SecurityEvent


@dataclass
class _PendingEBPF:
    window: EBPFWindow
    arrived_at: float = field(default_factory=time.monotonic)


@dataclass
class _PendingAI:
    event: AIEvent
    arrived_at: float = field(default_factory=time.monotonic)


class EventCorrelator:
    """
    Correlates eBPF windows and AI events into unified SecurityEvents.

    Usage:
        correlator = EventCorrelator(settings)

        # Feed from both sources
        security_events = correlator.add_ebpf(ebpf_window)
        security_events = correlator.add_ai(ai_event)

        # Periodically flush old unmatched events
        stale_events = correlator.flush_stale()
    """

    def __init__(self, settings: Settings) -> None:
        self._window_seconds = settings.pipeline.correlation_window_seconds
        self._max_age = float(settings.pipeline.correlation_window_seconds * 3)
        self._lock = threading.Lock()
        self._pending_ebpf: list[_PendingEBPF] = []
        self._pending_ai: list[_PendingAI] = []

    # ─────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────

    def add_ebpf(self, window: EBPFWindow) -> list[SecurityEvent]:
        """
        Process a new eBPF window. Returns SecurityEvents that could be
        produced by matching against pending AI events.
        """
        with self._lock:
            matched = self._match_ebpf_to_ai(window)
            if matched:
                return matched
            # No match — hold it in pending buffer
            self._pending_ebpf.append(_PendingEBPF(window=window))
            return []

    def add_ai(self, ai_event: AIEvent) -> list[SecurityEvent]:
        """
        Process a new AI event. Returns SecurityEvents produced by matching
        against pending eBPF windows.
        """
        with self._lock:
            matched = self._match_ai_to_ebpf(ai_event)
            if matched:
                return matched
            # No match — hold it in pending buffer
            self._pending_ai.append(_PendingAI(event=ai_event))
            return []

    def _merge(self, p_ebpf: _PendingEBPF, p_ai: _PendingAI) -> SecurityEvent:
        """Create a correlated SecurityEvent using the Builder."""
        return self._merged_event(p_ebpf.window, p_ai.event)

    def flush_stale(self) -> list[SecurityEvent]:
        """Flush unmatched events older than max_age to prevent memory leaks."""
        now = time.monotonic()
        released: list[SecurityEvent] = []

        with self._lock:
            fresh_ebpf = []
            for pending in self._pending_ebpf:
                if now - pending.arrived_at >= self._max_age:
                    released.append(self._ebpf_only_event(pending.window))
                else:
                    fresh_ebpf.append(pending)
            self._pending_ebpf = fresh_ebpf

            fresh_ai = []
            for pending in self._pending_ai:
                if now - pending.arrived_at >= self._max_age:
                    released.append(self._ai_only_event(pending.event))
                else:
                    fresh_ai.append(pending)
            self._pending_ai = fresh_ai

        return released

    def drain_all(self) -> list[SecurityEvent]:
        """
        Force-release ALL pending items as single-source events.
        Called on shutdown.
        """
        with self._lock:
            released = (
                [self._ebpf_only_event(p.window) for p in self._pending_ebpf]
                + [self._ai_only_event(p.event) for p in self._pending_ai]
            )
            self._pending_ebpf.clear()
            self._pending_ai.clear()
        return released

    @property
    def pending_counts(self) -> dict[str, int]:
        with self._lock:
            return {
                "ebpf": len(self._pending_ebpf),
                "ai": len(self._pending_ai),
            }

    # ─────────────────────────────────────────────────────────────────
    # Matching Logic
    # ─────────────────────────────────────────────────────────────────

    def _match_ebpf_to_ai(self, window: EBPFWindow) -> list[SecurityEvent]:
        """
        Try to match an incoming eBPF window against pending AI events.
        Returns matched SecurityEvents and removes matched AI events from pending.
        """
        window_ts = window.window_start.timestamp()
        matched_indices = []
        results = []

        for i, pending in enumerate(self._pending_ai):
            ai_ts = pending.event.timestamp.timestamp()
            time_delta = abs(window_ts - ai_ts)

            if time_delta <= self._window_seconds:
                # Time match — also check pod/process name if available
                if self._names_compatible(window, pending.event):
                    results.append(self._merged_event(window, pending.event))
                    matched_indices.append(i)
                    break   # One eBPF window → one AI event match

        # Remove matched AI events (in reverse order to preserve indices)
        for i in reversed(matched_indices):
            self._pending_ai.pop(i)

        return results

    def _match_ai_to_ebpf(self, ai_event: AIEvent) -> list[SecurityEvent]:
        """
        Try to match an incoming AI event against pending eBPF windows.
        Returns matched SecurityEvents and removes matched eBPF windows from pending.
        """
        ai_ts = ai_event.timestamp.timestamp()
        matched_indices = []
        results = []

        for i, pending in enumerate(self._pending_ebpf):
            window_ts = pending.window.window_start.timestamp()
            time_delta = abs(ai_ts - window_ts)

            if time_delta <= self._window_seconds:
                if self._names_compatible(pending.window, ai_event):
                    results.append(self._merged_event(pending.window, ai_event))
                    matched_indices.append(i)
                    break

        for i in reversed(matched_indices):
            self._pending_ebpf.pop(i)

        return results

    @staticmethod
    def _names_compatible(window: EBPFWindow, ai_event: AIEvent) -> bool:
        """
        Return True if the eBPF window and AI event are compatible by name.

        Compatible means:
          - Neither source specifies a name (time match is sufficient), OR
          - The AI pod/process name appears in the eBPF process list
        """
        ai_pod = ai_event.pod_name
        ai_proc = ai_event.process_name

        # If no name info on either side, time match is enough
        if (not ai_pod and not ai_proc) or not window.processes:
            return True

        # Check if AI pod_name or process_name appears in eBPF process list
        procs_lower = [p.lower() for p in window.processes]
        if ai_pod and any(ai_pod.lower() in p or p in ai_pod.lower() for p in procs_lower):
            return True
        if ai_proc and any(ai_proc.lower() in p or p in ai_proc.lower() for p in procs_lower):
            return True

        # No name match — still allow pure time-based correlation as fallback
        return True   # Be permissive; security decisions are made downstream

    # ─────────────────────────────────────────────────────────────────
    # SecurityEvent Builders
    # ─────────────────────────────────────────────────────────────────

    @staticmethod
    def _merged_event(window: EBPFWindow, ai_event: AIEvent) -> SecurityEvent:
        """Build a fully correlated SecurityEvent from both sources."""
        return SecurityEvent(
            # AI metadata
            prompt=ai_event.prompt,
            retrieved_chunks=ai_event.retrieved_chunks,
            retrieved_sensitivity=ai_event.retrieved_sensitivity,
            output_length=ai_event.output_length,
            model_name=ai_event.model_name,
            agent_name=ai_event.agent_name,
            destinations=list(ai_event.destinations),
            # eBPF telemetry
            ebpf_read_bytes=window.ebpf_read_bytes,
            ebpf_send_bytes=window.ebpf_send_bytes,
            ebpf_total_bytes=window.ebpf_total_bytes,
            process_count=window.process_count,
            event_count=window.event_count,
            hour=window.hour,
            after_hours=window.after_hours,
            outbound_ratio=window.outbound_ratio,
            read_then_send=window.read_then_send,
            # Kubernetes metadata (prefer AI event's pod info)
            pod_name=ai_event.pod_name,
            namespace=ai_event.namespace,
            container_name=ai_event.container_name,
            process_name=(
                ai_event.process_name
                or (window.processes[0] if window.processes else None)
            ),
            process_pid=window.pids[0] if window.pids else None,
            # Source tracking
            has_ebpf=True,
            has_ai_metadata=True,
        )

    @staticmethod
    def _ebpf_only_event(window: EBPFWindow) -> SecurityEvent:
        """Build a SecurityEvent from eBPF telemetry only (no AI metadata)."""
        return SecurityEvent.from_ebpf(
            ebpf_read_bytes=window.ebpf_read_bytes,
            ebpf_send_bytes=window.ebpf_send_bytes,
            ebpf_total_bytes=window.ebpf_total_bytes,
            process_count=window.process_count,
            event_count=window.event_count,
            hour=window.hour,
            process_name=window.processes[0] if window.processes else None,
            process_pid=window.pids[0] if window.pids else None,
        )

    @staticmethod
    def _ai_only_event(ai_event: AIEvent) -> SecurityEvent:
        """Build a SecurityEvent from AI metadata only (no eBPF telemetry)."""
        event = SecurityEvent.from_ai_metadata(
            prompt=ai_event.prompt or "",
            retrieved_chunks=ai_event.retrieved_chunks,
            retrieved_sensitivity=ai_event.retrieved_sensitivity,
            output_length=ai_event.output_length,
            model_name=ai_event.model_name,
            agent_name=ai_event.agent_name,
            pod_name=ai_event.pod_name,
            namespace=ai_event.namespace,
        )
        event.destinations = list(ai_event.destinations)
        return event
