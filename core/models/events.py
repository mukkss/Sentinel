"""
Sentinel SecurityEvent — the single unified event representation.

Every component in the pipeline operates on this dataclass.
eBPF telemetry and AI agent metadata are correlated into a SecurityEvent
before any risk scoring begins.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any


@dataclass
class SecurityEvent:
    """
    Unified event combining eBPF kernel telemetry, AI agent metadata,
    and Kubernetes context. This is the sole input to the security pipeline.
    """

    # ── Event Identity ──────────────────────────────────────────────
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ── AI Metadata (emitted by telemetry instrumentation layer) ──────
    prompt: str | None = None
    retrieved_chunks: int = 0
    retrieved_sensitivity: float = 0.0   # 0.0 = public, 1.0 = internal, 2.0 = restricted
    output_length: int = 0
    model_name: str | None = None
    agent_name: str | None = None
    framework: str | None = None         # e.g. "langchain", "crewai", "adk", "openai"
    destinations: list[str] = field(default_factory=list)  # hosts the agent calls (egress monitoring)

    # ── eBPF Telemetry (collected from kernel tracepoints) ──────────
    ebpf_read_bytes: int = 0
    ebpf_send_bytes: int = 0
    ebpf_total_bytes: int = 0
    process_count: int = 0
    event_count: int = 0
    hour: int = field(default_factory=lambda: datetime.now(timezone.utc).hour)
    after_hours: bool = False
    outbound_ratio: float = 0.0
    read_then_send: bool = False

    # ── Kubernetes / Container Metadata ─────────────────────────────
    cluster_name: str | None = None      # Kubernetes cluster identifier
    namespace: str | None = None         # Kubernetes namespace
    node_name: str | None = None         # Node the pod is scheduled on
    pod_name: str | None = None          # Pod name
    container_name: str | None = None    # Container within the pod
    container_id: str | None = None      # Container runtime ID (docker://, containerd://)
    container_runtime: str | None = None # "docker", "containerd", "cri-o"
    image_name: str | None = None        # Container image (e.g. "myregistry/agent:v1.2")
    service_account: str | None = None   # Kubernetes service account name

    # ── Process Metadata ───────────────────────────────────────────
    process_name: str | None = None      # Process comm name (from eBPF)
    process_pid: int | None = None       # Process ID (from eBPF tracepoints)

    # ── Source Tracking ─────────────────────────────────────────────
    has_ebpf: bool = False       # True if eBPF telemetry was correlated
    has_ai_metadata: bool = False  # True if AI agent emitted metadata

    # ─────────────────────────────────────────────────────────────────
    # Factory Methods
    # ─────────────────────────────────────────────────────────────────

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityEvent:
        """
        Create a SecurityEvent from a raw dictionary.
        Handles type coercion for boolean fields that may arrive as int (0/1)
        from CSV or JSON sources.
        """
        coerced = dict(data)

        # Coerce int 0/1 → bool for fields that are bool in the schema
        for bool_field in ("after_hours", "read_then_send", "has_ebpf", "has_ai_metadata"):
            if bool_field in coerced and not isinstance(coerced[bool_field], bool):
                coerced[bool_field] = bool(int(coerced[bool_field]))

        # Inject defaults for missing identity fields
        if "event_id" not in coerced:
            coerced["event_id"] = str(uuid.uuid4())
        if "timestamp" not in coerced:
            coerced["timestamp"] = datetime.now(timezone.utc)

        # Filter to only known fields (ignore extra keys)
        known_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in coerced.items() if k in known_fields}

        return cls(**filtered)

    @classmethod
    def from_ebpf(
        cls,
        ebpf_read_bytes: int,
        ebpf_send_bytes: int,
        ebpf_total_bytes: int,
        process_count: int,
        event_count: int,
        hour: int,
        *,
        process_name: str | None = None,
        process_pid: int | None = None,
        pod_name: str | None = None,
        namespace: str | None = None,
        container_name: str | None = None,
    ) -> SecurityEvent:
        """
        Create a SecurityEvent from eBPF telemetry only (no AI metadata yet).
        Computed fields (after_hours, outbound_ratio, read_then_send) are
        derived automatically.
        """
        return cls(
            ebpf_read_bytes=ebpf_read_bytes,
            ebpf_send_bytes=ebpf_send_bytes,
            ebpf_total_bytes=ebpf_total_bytes,
            process_count=process_count,
            event_count=event_count,
            hour=hour,
            after_hours=(hour < 6 or hour > 20),
            outbound_ratio=(
                ebpf_send_bytes / (ebpf_read_bytes + 1)
                if ebpf_read_bytes > 0
                else 0.0
            ),
            read_then_send=(ebpf_read_bytes > 0 and ebpf_send_bytes > 0),
            process_name=process_name,
            process_pid=process_pid,
            pod_name=pod_name,
            namespace=namespace,
            container_name=container_name,
            has_ebpf=True,
            has_ai_metadata=False,
        )

    @classmethod
    def from_ai_metadata(
        cls,
        prompt: str,
        retrieved_chunks: int,
        retrieved_sensitivity: float,
        output_length: int,
        *,
        model_name: str | None = None,
        agent_name: str | None = None,
        pod_name: str | None = None,
        namespace: str | None = None,
    ) -> SecurityEvent:
        """
        Create a SecurityEvent from AI agent metadata only (no eBPF yet).
        Used when the agent emits metadata before eBPF telemetry is correlated.
        """
        return cls(
            prompt=prompt,
            retrieved_chunks=retrieved_chunks,
            retrieved_sensitivity=retrieved_sensitivity,
            output_length=output_length,
            model_name=model_name,
            agent_name=agent_name,
            pod_name=pod_name,
            namespace=namespace,
            has_ebpf=False,
            has_ai_metadata=True,
        )

    def merge_ebpf(
        self,
        ebpf_read_bytes: int,
        ebpf_send_bytes: int,
        ebpf_total_bytes: int,
        process_count: int,
        event_count: int,
        hour: int,
        *,
        process_name: str | None = None,
    ) -> SecurityEvent:
        """
        Return a new SecurityEvent with eBPF telemetry merged into an
        existing AI-metadata-only event. Used by the event correlator.
        """
        merged = SecurityEvent(
            # Keep existing identity and AI metadata
            event_id=self.event_id,
            timestamp=self.timestamp,
            prompt=self.prompt,
            retrieved_chunks=self.retrieved_chunks,
            retrieved_sensitivity=self.retrieved_sensitivity,
            output_length=self.output_length,
            model_name=self.model_name,
            agent_name=self.agent_name,
            destinations=list(self.destinations),
            # Inject eBPF telemetry
            ebpf_read_bytes=ebpf_read_bytes,
            ebpf_send_bytes=ebpf_send_bytes,
            ebpf_total_bytes=ebpf_total_bytes,
            process_count=process_count,
            event_count=event_count,
            hour=hour,
            after_hours=(hour < 6 or hour > 20),
            outbound_ratio=(
                ebpf_send_bytes / (ebpf_read_bytes + 1)
                if ebpf_read_bytes > 0
                else 0.0
            ),
            read_then_send=(ebpf_read_bytes > 0 and ebpf_send_bytes > 0),
            # Kubernetes metadata — keep existing, fill gaps
            namespace=self.namespace,
            pod_name=self.pod_name,
            container_name=self.container_name,
            process_name=process_name or self.process_name,
            # Source tracking
            has_ebpf=True,
            has_ai_metadata=self.has_ai_metadata,
        )
        return merged

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a plain dictionary for JSON/logging."""
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d
