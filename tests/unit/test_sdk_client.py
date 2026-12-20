import json
import os
import sys
from unittest.mock import MagicMock, patch

import requests

SDK_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "sdk", "python")
)
if SDK_DIR not in sys.path:
    sys.path.insert(0, SDK_DIR)

from sentinel_sdk import TelemetryClient  # noqa: E402
from sentinel_sdk.client import SentinelInstrumentation  # noqa: E402


def test_telemetry_client_is_exported_sdk_class():
    assert TelemetryClient is SentinelInstrumentation or issubclass(
        TelemetryClient, SentinelInstrumentation
    )


def test_track_event_posts_documented_payload():
    client = TelemetryClient(endpoint="http://x:9090", agent_name="a")
    with patch("sentinel_sdk.client.requests.post") as post:
        post.return_value = MagicMock()
        client.track_event(
            agent_name="financial-bot",
            prompt="hi",
            retrieved_chunks=2,
            retrieved_sensitivity=2.0,
        )
        client.shutdown(wait=True)

    post.assert_called_once()
    args, kwargs = post.call_args
    assert args[0] == "http://x:9090/events/ai"
    body = kwargs["json"]
    assert body["agent_name"] == "financial-bot"
    assert body["prompt"] == "hi"
    assert body["retrieved_chunks"] == 2
    assert body["retrieved_sensitivity"] == 2.0


def test_track_event_falls_back_to_constructor_agent_name():
    client = TelemetryClient(endpoint="http://x:9090", agent_name="default-agent")
    with patch("sentinel_sdk.client.requests.post") as post:
        post.return_value = MagicMock()
        client.track_event(prompt="hi")
        client.shutdown(wait=True)

    assert post.call_args.kwargs["json"]["agent_name"] == "default-agent"


def test_failing_post_does_not_raise_from_track_event():
    client = TelemetryClient(endpoint="http://x:9090", agent_name="a")
    with patch(
        "sentinel_sdk.client.requests.post",
        side_effect=requests.ConnectionError("boom"),
    ):
        client.track_event(agent_name="financial-bot", prompt="hi")
        client.shutdown(wait=True)
