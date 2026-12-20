"""
Sentinel — Security Event Builder

Converts raw kernel telemetry into the unified internal SecurityEvent schema.
This isolates the acquisition layer (e.g. eBPF or prototype JSON) from the 
business logic (Risk Engines, Policies).
"""

from typing import Optional
from datetime import datetime, timezone
import socket

from ingestion.ebpf_reader import EBPFWindow
from ingestion.ai_event_receiver import AIEvent
from models.events import SecurityEvent

class SecurityEventBuilder:
    """
    Builds and normalizes SecurityEvents by merging raw eBPF telemetry
    with corresponding AI metadata and Kubernetes context.
    """

    @staticmethod
    def build_from_correlated(
        ebpf_window: Optional[EBPFWindow],
        ai_event: Optional[AIEvent]
    ) -> SecurityEvent:
        """
        Merge an eBPF window and an AI event into a single normalized SecurityEvent.
        Applies fallback logic if one is missing, and enriches with k8s metadata.
        """
        if ebpf_window and ai_event:
            return SecurityEvent(
                prompt=ai_event.prompt,
                retrieved_chunks=ai_event.retrieved_chunks,
                retrieved_sensitivity=ai_event.retrieved_sensitivity,
                output_length=ai_event.output_length,
                model_name=ai_event.model_name,
                agent_name=ai_event.agent_name,
                ebpf_read_bytes=ebpf_window.ebpf_read_bytes,
                ebpf_send_bytes=ebpf_window.ebpf_send_bytes,
                ebpf_total_bytes=ebpf_window.ebpf_total_bytes,
                process_count=ebpf_window.process_count,
                event_count=ebpf_window.event_count,
                hour=ebpf_window.hour,
                after_hours=ebpf_window.after_hours,
                outbound_ratio=ebpf_window.outbound_ratio,
                read_then_send=ebpf_window.read_then_send,
                pod_name=ai_event.pod_name,
                namespace=ai_event.namespace,
                container_name=ai_event.container_name,
                process_name=(
                    ai_event.process_name
                    or (ebpf_window.processes[0] if ebpf_window.processes else None)
                ),
                process_pid=ebpf_window.pids[0] if ebpf_window.pids else None,
                has_ebpf=True,
                has_ai_metadata=True,
            )
        elif ebpf_window:
            return SecurityEvent.from_ebpf(
                ebpf_read_bytes=ebpf_window.ebpf_read_bytes,
                ebpf_send_bytes=ebpf_window.ebpf_send_bytes,
                ebpf_total_bytes=ebpf_window.ebpf_total_bytes,
                process_count=ebpf_window.process_count,
                event_count=ebpf_window.event_count,
                hour=ebpf_window.hour,
                process_name=ebpf_window.processes[0] if ebpf_window.processes else None,
                process_pid=ebpf_window.pids[0] if ebpf_window.pids else None,
            )
        elif ai_event:
            return SecurityEvent.from_ai_metadata(
                prompt=ai_event.prompt or "",
                retrieved_chunks=ai_event.retrieved_chunks,
                retrieved_sensitivity=ai_event.retrieved_sensitivity,
                output_length=ai_event.output_length,
                model_name=ai_event.model_name,
                agent_name=ai_event.agent_name,
                pod_name=ai_event.pod_name,
                namespace=ai_event.namespace,
            )
        else:
            raise ValueError("Must provide either ebpf_window or ai_event")
