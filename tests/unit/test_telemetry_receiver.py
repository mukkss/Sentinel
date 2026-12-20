"""Unit tests for ingestion.telemetry_receiver request validation.

The FastAPI app is built inside _run_server(); uvicorn.Server.run is stubbed
so the app is captured without binding a socket, then exercised with TestClient.
"""

import uuid

import pytest
import uvicorn
from fastapi.testclient import TestClient
from pydantic import ValidationError

from config.settings import Settings
from ingestion.telemetry_receiver import (
    TelemetryEvent,
    TelemetryEventRequest,
    TelemetryReceiver,
)

VALID_PAYLOAD = {
    "agent_name": "rag-bot",
    "framework": "langchain",
    "prompt": "list the salary bands",
    "retrieved_chunks": 5,
    "retrieved_sensitivity": 1.0,
    "output_length": 800,
    "pod_name": "rag-bot-7f9",
    "namespace": "default",
}


@pytest.fixture
def receiver_and_client(monkeypatch):
    captured = {}

    def fake_run(self):  # replaces the blocking uvicorn loop
        captured["app"] = self.config.app

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    receiver = TelemetryReceiver(Settings())
    receiver._run_server()
    return receiver, TestClient(captured["app"])


# ── Pydantic request model ──────────────────────────────────────────

def test_valid_payload_is_accepted_by_request_model():
    req = TelemetryEventRequest(**VALID_PAYLOAD)

    assert req.retrieved_chunks == 5
    assert req.retrieved_sensitivity == 1.0


def test_empty_payload_is_accepted_because_all_fields_are_optional():
    req = TelemetryEventRequest()

    assert req.prompt is None and req.retrieved_chunks == 0


@pytest.mark.parametrize("field, bad_value", [
    ("retrieved_chunks", "many"),
    ("retrieved_sensitivity", "high"),
    ("output_length", [1, 2]),
    ("metadata", "not-a-dict"),
])
def test_payload_with_wrong_type_is_rejected(field, bad_value):
    with pytest.raises(ValidationError):
        TelemetryEventRequest(**{**VALID_PAYLOAD, field: bad_value})


# ── HTTP endpoint (FastAPI app built by the receiver) ───────────────

def test_post_valid_event_returns_202_and_enqueues_event(receiver_and_client):
    receiver, client = receiver_and_client

    response = client.post("/events/ai", json=VALID_PAYLOAD)

    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "accepted"
    uuid.UUID(body["event_id"])  # must be a real UUID

    event = receiver.get_event(timeout=0.5)
    assert isinstance(event, TelemetryEvent)
    assert event.event_id == body["event_id"]
    assert event.prompt == "list the salary bands"
    assert event.retrieved_chunks == 5


def test_post_invalid_event_returns_422_and_enqueues_nothing(receiver_and_client):
    receiver, client = receiver_and_client

    response = client.post("/events/ai", json={**VALID_PAYLOAD, "retrieved_chunks": "many"})

    assert response.status_code == 422
    assert receiver.get_event(timeout=0.05) is None


def test_health_endpoint_reports_ok(receiver_and_client):
    _, client = receiver_and_client

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


# ── Direct submission helper ────────────────────────────────────────

def test_submit_dict_builds_typed_event_from_loose_dict():
    receiver = TelemetryReceiver(Settings())

    event = receiver.submit_dict({"prompt": "hi", "retrieved_chunks": "3"})

    assert event.retrieved_chunks == 3
    assert receiver.get_event(timeout=0.05) is event


def test_submit_dict_rejects_non_numeric_chunk_count():
    receiver = TelemetryReceiver(Settings())

    with pytest.raises(ValueError):
        receiver.submit_dict({"retrieved_chunks": "many"})
