"""Bearer-token authentication for the telemetry receiver and SDK."""

import logging
import os
import sys
from dataclasses import replace
from unittest.mock import MagicMock, patch

import pytest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "core"))
SDK_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "sdk", "python")
)
for p in (CORE_DIR, SDK_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

from fastapi.testclient import TestClient  # noqa: E402

from config.settings import IngestConfig, Settings  # noqa: E402
from ingestion.telemetry_receiver import TelemetryReceiver  # noqa: E402
from sentinel_sdk.client import SentinelInstrumentation  # noqa: E402

TOKEN = "s3cret-token"
BODY = {"agent_name": "rag-bot", "framework": "langchain", "prompt": "hi"}


def _receiver(token: str | None) -> TelemetryReceiver:
    settings = Settings(ingest=IngestConfig(telemetry_auth_token=token))
    return TelemetryReceiver(settings)


def _client(token: str | None) -> tuple[TelemetryReceiver, TestClient]:
    receiver = _receiver(token)
    return receiver, TestClient(receiver._build_app())


def test_missing_header_is_rejected_and_not_enqueued():
    receiver, client = _client(TOKEN)
    resp = client.post("/events/ai", json=BODY)
    assert resp.status_code == 401
    assert receiver.queue_size == 0


def test_wrong_token_is_rejected_and_not_enqueued():
    receiver, client = _client(TOKEN)
    resp = client.post(
        "/events/ai", json=BODY, headers={"Authorization": "Bearer not-the-token"}
    )
    assert resp.status_code == 401
    assert receiver.queue_size == 0


def test_correct_token_is_accepted_and_enqueued():
    receiver, client = _client(TOKEN)
    resp = client.post(
        "/events/ai", json=BODY, headers={"Authorization": f"Bearer {TOKEN}"}
    )
    assert resp.status_code == 202
    assert receiver.queue_size == 1
    assert receiver.get_event(timeout=0.1).agent_name == "rag-bot"


def test_no_token_configured_accepts_and_logs_warning(caplog):
    receiver = _receiver(None)
    with caplog.at_level(logging.WARNING):
        client = TestClient(receiver._build_app())
    assert any(
        r.levelno == logging.WARNING and "unauthenticated" in r.getMessage()
        for r in caplog.records
    )
    resp = client.post("/events/ai", json=BODY)
    assert resp.status_code == 202
    assert receiver.queue_size == 1


def test_sdk_sends_bearer_header_when_token_given():
    client = SentinelInstrumentation(
        endpoint="http://x:9090", agent_name="a", token=TOKEN
    )
    with patch("sentinel_sdk.client.requests.post") as post:
        post.return_value = MagicMock()
        client.report_event(prompt="hi")
        client.shutdown(wait=True)

    headers = post.call_args.kwargs.get("headers") or {}
    assert headers.get("Authorization") == f"Bearer {TOKEN}"
