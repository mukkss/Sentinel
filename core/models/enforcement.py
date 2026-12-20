"""
Sentinel — Enforcement Result Model

The output of the Enforcement Engine. Records what defensive actions
were actually executed (or attempted) in response to a SecurityVerdict.

Each enforcement action produces an individual EnforcementActionRecord
with its own target, timing, and error tracking. The top-level
EnforcementResult aggregates all records for a single verdict.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class EnforcementAction(str, Enum):
    """Enumeration of enforcement actions the engine can take."""
    PASSTHROUGH = "PASSTHROUGH"         # ALLOW — no action taken
    AUDIT_LOG = "AUDIT_LOG"             # REVIEW — logged for manual review
    BLOCK_RESPONSE = "BLOCK_RESPONSE"   # BLOCK — response payload was sanitized/denied
    KILL_PROCESS = "KILL_PROCESS"       # BLOCK — OS process was terminated
    ISOLATE_POD = "ISOLATE_POD"         # BLOCK — Kubernetes pod was isolated/deleted
    ALERT_SIEM = "ALERT_SIEM"           # REVIEW/BLOCK — alert pushed to SIEM


@dataclass
class EnforcementActionRecord:
    """
    A single enforcement action with its own target, timing, and status.

    Each handler in the enforcement chain produces one or more records.
    This granularity enables per-action Prometheus metrics, debugging,
    and audit trails.
    """
    action: EnforcementAction
    success: bool = True
    target_type: str = ""               # "process", "pod", "response", "siem", "audit"
    target_id: str = ""                 # PID, pod name, endpoint URL, etc.
    execution_time_ms: float = 0.0      # Wall-clock time for this action
    error_message: str | None = None    # Error detail if success=False

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "action": self.action.value,
            "success": self.success,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "execution_time_ms": round(self.execution_time_ms, 3),
        }
        if self.error_message:
            d["error_message"] = self.error_message
        return d


@dataclass
class EnforcementResult:
    """
    Aggregated outcome of all enforcement actions taken for a single
    SecurityVerdict.

    A single verdict may trigger multiple enforcement actions
    (e.g., KILL_PROCESS + ALERT_SIEM + AUDIT_LOG), each tracked
    as an individual EnforcementActionRecord.
    """

    # ── Reference ────────────────────────────────────────────────────
    event_id: str = ""
    verdict_action: str = "REVIEW"           # The original policy action
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # ── Enforcement Outcome ──────────────────────────────────────────
    action_records: list[EnforcementActionRecord] = field(default_factory=list)
    success: bool = True                     # True if all actions completed
    total_execution_time_ms: float = 0.0     # Total wall-clock for all actions

    # ── Legacy Detail Fields (kept for backward compat) ──────────────
    process_killed: int | None = None        # PID that was terminated (if any)
    pod_isolated: str | None = None          # Pod name that was isolated (if any)
    block_reason: str = ""                   # Human-readable reason for block
    kill_skipped_reason: str | None = None   # Why no KILL_PROCESS was attempted (e.g. no target PID)
    errors: list[str] = field(default_factory=list)  # Aggregated error messages

    # ── Context ──────────────────────────────────────────────────────
    agent_name: str | None = None
    namespace: str | None = None
    pod_name: str | None = None

    # ── Convenience: legacy actions_taken list ───────────────────────

    @property
    def actions_taken(self) -> list[EnforcementAction]:
        """List of EnforcementAction enums from all records."""
        return [r.action for r in self.action_records]

    @property
    def was_enforced(self) -> bool:
        """True if any active enforcement action was taken (not just passthrough)."""
        return any(
            r.action not in (EnforcementAction.PASSTHROUGH,)
            for r in self.action_records
        )

    @property
    def action_names(self) -> list[str]:
        return [r.action.value for r in self.action_records]

    def add_record(self, record: EnforcementActionRecord) -> None:
        """Append an action record and update aggregated fields."""
        self.action_records.append(record)
        self.total_execution_time_ms += record.execution_time_ms
        if not record.success:
            self.success = False
            if record.error_message:
                self.errors.append(record.error_message)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        d["action_records"] = [r.to_dict() for r in self.action_records]
        d["actions_taken"] = self.action_names
        return d

    def to_log_entry(self) -> dict[str, Any]:
        """Compact representation for structured logging."""
        entry: dict[str, Any] = {
            "event": "enforcement_result",
            "event_id": self.event_id,
            "verdict_action": self.verdict_action,
            "actions_taken": self.action_names,
            "success": self.success,
            "total_execution_time_ms": round(self.total_execution_time_ms, 3),
        }

        if self.process_killed is not None:
            entry["process_killed"] = self.process_killed
        if self.pod_isolated:
            entry["pod_isolated"] = self.pod_isolated
        if self.block_reason:
            entry["block_reason"] = self.block_reason
        if self.errors:
            entry["errors"] = self.errors
        if self.agent_name:
            entry["agent"] = self.agent_name
        if self.namespace:
            entry["namespace"] = self.namespace

        # Include per-action detail for blocked events
        if self.verdict_action == "BLOCK":
            entry["action_details"] = [r.to_dict() for r in self.action_records]

        return entry
