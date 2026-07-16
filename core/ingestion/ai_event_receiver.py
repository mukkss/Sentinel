"""
Backward compatibility shim — redirects to telemetry_receiver.py

All new code should import from ingestion.telemetry_receiver directly.
"""

from ingestion.telemetry_receiver import (  # noqa: F401
    TelemetryEvent as AIEvent,
    TelemetryEventRequest as AIEventRequest,
    TelemetryReceiver as AIEventReceiver,
)
