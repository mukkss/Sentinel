"""
Sentinel — Telemetry Receiver

Framework-agnostic HTTP receiver for AI agent and framework telemetry.
Runs FastAPI via uvicorn in a background daemon thread.

Supports telemetry from any AI framework: LangChain, ADK, CrewAI,
Agno, OpenAI wrappers, MCP, and custom integrations — all through
a unified TelemetryEvent schema.

API:
  POST /events/ai   — Submit a telemetry event (async, returns 202)
  GET  /health      — Liveness check

Design:
  - Thread-safe internal queue (queue.Queue)
  - FastAPI app and uvicorn server built at start() time
  - Consumer calls get_event(timeout) to drain the queue
  - submit_event() enables direct injection (for testing, simulation, SDK)
"""

from __future__ import annotations

import hmac
import logging
import queue
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Annotated, Any

from config.settings import Settings
from fastapi import Depends, Header, HTTPException
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

# Bounds on client-supplied destination lists (untrusted input).
MAX_DESTINATIONS = 50
MAX_DESTINATION_LENGTH = 253   # DNS name maximum


# ─────────────────────────────────────────────────────────────────────
# TelemetryEvent Data Type
# ─────────────────────────────────────────────────────────────────────

@dataclass
class TelemetryEvent:
    """
    Metadata emitted by an AI agent or framework to the Sentinel collector.
    Fields correspond 1:1 with the AI Metadata section of SecurityEvent.

    Framework-agnostic: works with LangChain, ADK, CrewAI, Agno,
    OpenAI wrappers, MCP, or any custom integration.
    """
    event_id: str
    timestamp: datetime

    # Agent/framework identity
    agent_name: str | None = None
    model_name: str | None = None
    framework: str | None = None         # e.g. "langchain", "crewai", "adk"

    # Prompt & context
    prompt: str | None = None
    retrieved_chunks: int = 0
    retrieved_sensitivity: float = 0.0   # 0=public 1=internal 2=restricted
    output_length: int = 0

    # Kubernetes context
    pod_name: str | None = None
    namespace: str | None = None
    container_name: str | None = None
    process_name: str | None = None

    # Extended metadata (arbitrary key/value pairs from frameworks)
    metadata: dict[str, Any] | None = None

    # Destination hosts the agent calls (e.g. "api.openai.com"), for egress monitoring
    destinations: list[str] = field(default_factory=list)


# Backward compatibility alias
AIEvent = TelemetryEvent


class TelemetryEventRequest(BaseModel):
    """Pydantic model for HTTP request body validation."""
    agent_name: str | None = None
    model_name: str | None = None
    framework: str | None = None
    prompt: str | None = None
    retrieved_chunks: int = 0
    retrieved_sensitivity: float = 0.0
    output_length: int = 0
    pod_name: str | None = None
    namespace: str | None = None
    container_name: str | None = None
    process_name: str | None = None
    metadata: dict[str, Any] | None = None
    destinations: list[
        Annotated[str, Field(max_length=MAX_DESTINATION_LENGTH)]
    ] = Field(default_factory=list, max_length=MAX_DESTINATIONS)


# Backward compatibility alias
AIEventRequest = TelemetryEventRequest


# ─────────────────────────────────────────────────────────────────────
# Telemetry Receiver
# ─────────────────────────────────────────────────────────────────────

from engines.base import BaseTelemetryCollector

class TelemetryReceiver(BaseTelemetryCollector):
    """
    Framework-agnostic HTTP receiver for AI telemetry events.

    Usage:
        receiver = TelemetryReceiver(settings)
        receiver.start()
        while running:
            event = receiver.get_event(timeout=0.5)
            if event:
                correlator.add_ai(event)
        receiver.stop()

    AI agents/frameworks submit events via HTTP:
        POST http://sentinel-collector:9090/events/ai
        Content-Type: application/json
        {
            "agent_name": "rag-bot",
            "framework": "langchain",
            "prompt": "...",
            "retrieved_chunks": 5,
            "retrieved_sensitivity": 1.0,
            "output_length": 800
        }
    """

    def __init__(self, settings: Settings) -> None:
        self._host = settings.ingest.receiver_host
        self._port = settings.ingest.receiver_port
        self._auth_token = settings.ingest.telemetry_auth_token
        self._queue: queue.Queue[TelemetryEvent] = queue.Queue(maxsize=2000)
        self._server: Any = None
        self._thread: threading.Thread | None = None

    # ── Public API ────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the FastAPI/uvicorn server in a background daemon thread."""
        self._thread = threading.Thread(
            target=self._run_server,
            daemon=True,
            name="telemetry-receiver",
        )
        self._thread.start()

    def stop(self) -> None:
        """Gracefully stop the HTTP server."""
        if self._server is not None:
            self._server.should_exit = True
        if self._thread:
            self._thread.join(timeout=5.0)

    def get_event(self, timeout: float = 0.1) -> TelemetryEvent | None:
        """Dequeue the next telemetry event, or return None on timeout."""
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def submit_event(self, event: TelemetryEvent) -> None:
        """
        Directly enqueue a TelemetryEvent without going through HTTP.
        Used by tests, the simulation mode, and the Python SDK.
        """
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            pass   # Drop on backpressure

    def submit_dict(self, data: dict) -> TelemetryEvent:
        """
        Helper — build a TelemetryEvent from a raw dict and submit it.
        Useful for manual testing and scripted simulation.
        """
        event = TelemetryEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            agent_name=data.get("agent_name"),
            model_name=data.get("model_name"),
            framework=data.get("framework"),
            prompt=data.get("prompt"),
            retrieved_chunks=int(data.get("retrieved_chunks", 0)),
            retrieved_sensitivity=float(data.get("retrieved_sensitivity", 0.0)),
            output_length=int(data.get("output_length", 0)),
            pod_name=data.get("pod_name"),
            namespace=data.get("namespace"),
            container_name=data.get("container_name"),
            process_name=data.get("process_name"),
            metadata=data.get("metadata"),
            destinations=list(data.get("destinations") or []),
        )
        self.submit_event(event)
        return event

    @property
    def endpoint(self) -> str:
        return f"http://{self._host}:{self._port}"

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def queue_size(self) -> int:
        return self._queue.qsize()

    # ── FastAPI Application ───────────────────────────────────────────

    def _build_app(self):
        """Build the FastAPI application (no server is started)."""
        from fastapi import FastAPI

        app = FastAPI(
            title="Sentinel Telemetry Receiver",
            description="Receives AI framework telemetry for security analysis",
            version="1.0.0",
        )
        event_queue = self._queue  # local ref for closure
        expected_token = self._auth_token

        if expected_token is None:
            logger.warning(
                "Telemetry receiver is unauthenticated: SENTINEL_TELEMETRY_TOKEN "
                "is not set, so any client can submit events."
            )

        def require_token(authorization: str | None = Header(default=None)) -> None:
            if expected_token is None:
                return
            scheme, _, presented = (authorization or "").partition(" ")
            if scheme != "Bearer" or not hmac.compare_digest(
                presented.encode(), expected_token.encode()
            ):
                raise HTTPException(status_code=401, detail="invalid or missing bearer token")

        @app.get("/health")
        def health():
            return {
                "status": "ok",
                "service": "sentinel-telemetry-receiver",
                "queue_depth": event_queue.qsize(),
            }

        @app.post("/events/ai", status_code=202, dependencies=[Depends(require_token)])
        def receive_telemetry_event(req: TelemetryEventRequest):
            """
            Accept a telemetry event. Returns 202 Accepted immediately.
            Processing happens asynchronously by the Sentinel worker.
            """
            event = TelemetryEvent(
                event_id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc),
                agent_name=req.agent_name,
                model_name=req.model_name,
                framework=req.framework,
                prompt=req.prompt,
                retrieved_chunks=req.retrieved_chunks,
                retrieved_sensitivity=req.retrieved_sensitivity,
                output_length=req.output_length,
                pod_name=req.pod_name,
                namespace=req.namespace,
                container_name=req.container_name,
                process_name=req.process_name,
                metadata=req.metadata,
                destinations=list(req.destinations),
            )
            try:
                event_queue.put_nowait(event)
            except queue.Full:
                pass  # Backpressure — drop event, log externally
            return {
                "event_id": event.event_id,
                "status": "accepted",
            }

        return app

    def _run_server(self) -> None:
        """Build the FastAPI app and run uvicorn (blocking)."""
        import uvicorn

        app = self._build_app()
        config = uvicorn.Config(
            app,
            host=self._host,
            port=self._port,
            log_level="warning",   # Suppress access logs in production
            access_log=False,
        )
        self._server = uvicorn.Server(config)
        self._server.run()


# Backward compatibility aliases
AIEventReceiver = TelemetryReceiver
