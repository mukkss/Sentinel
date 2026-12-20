"""SDK sends the kernel comm of the current process as process_name."""

import os
import sys
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
import uvicorn

SDK_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "sdk", "python")
)
if SDK_DIR not in sys.path:
    sys.path.insert(0, SDK_DIR)

from sentinel_sdk.client import SentinelInstrumentation  # noqa: E402
from config.settings import Settings  # noqa: E402
from ingestion.telemetry_receiver import TelemetryEvent, TelemetryReceiver  # noqa: E402


def _sent_payload(client, **kwargs):
    with patch("sentinel_sdk.client.requests.post") as post:
        post.return_value = MagicMock()
        client.report_event(prompt="hi", **kwargs)
        client.shutdown(wait=True)
    return post.call_args.kwargs["json"]


def test_payload_carries_process_name_from_proc_self_comm(tmp_path, monkeypatch):
    comm = tmp_path / "comm"
    comm.write_text("rag-bot-worker\n")
    monkeypatch.setattr(
        "sentinel_sdk.client._PROC_COMM_PATH", str(comm), raising=False
    )
    client = SentinelInstrumentation(endpoint="http://x:9090", agent_name="a")

    body = _sent_payload(client)

    assert body["process_name"] == "rag-bot-worker"


def test_constructor_process_name_overrides_comm(tmp_path, monkeypatch):
    comm = tmp_path / "comm"
    comm.write_text("rag-bot-worker\n")
    monkeypatch.setattr(
        "sentinel_sdk.client._PROC_COMM_PATH", str(comm), raising=False
    )
    client = SentinelInstrumentation(
        endpoint="http://x:9090", agent_name="a", process_name="custom-proc"
    )

    body = _sent_payload(client)

    assert body["process_name"] == "custom-proc"


def test_comm_read_failure_falls_back_to_truncated_argv0(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "sentinel_sdk.client._PROC_COMM_PATH",
        str(tmp_path / "missing-comm"),
        raising=False,
    )
    monkeypatch.setattr(
        sys, "argv", ["/opt/bin/some-very-long-agent-binary-name", "--flag"]
    )
    client = SentinelInstrumentation(endpoint="http://x:9090", agent_name="a")

    body = _sent_payload(client)

    assert body["process_name"] == "some-very-long-"
    assert len(body["process_name"]) <= 15


def test_process_name_survives_receiver_post(monkeypatch, tmp_path):
    captured = {}

    def fake_run(self):
        captured["app"] = self.config.app

    monkeypatch.setattr(uvicorn.Server, "run", fake_run)
    receiver = TelemetryReceiver(Settings())
    receiver._run_server()
    http = TestClient(captured["app"])

    comm = tmp_path / "comm"
    comm.write_text("rag-bot-worker\n")
    monkeypatch.setattr(
        "sentinel_sdk.client._PROC_COMM_PATH", str(comm), raising=False
    )
    client = SentinelInstrumentation(endpoint="http://x:9090", agent_name="a")
    body = _sent_payload(client)

    response = http.post("/events/ai", json=body)

    assert response.status_code == 202
    event = receiver.get_event(timeout=0.5)
    assert isinstance(event, TelemetryEvent)
    assert event.process_name == "rag-bot-worker"
