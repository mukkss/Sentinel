"""
Sentinel — AI Agent Instrumentation SDK

Provides a non-blocking client to emit AI metadata (prompts, context, model names)
to the Sentinel AI Runtime Security Platform.
"""

import functools
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

import requests

logger = logging.getLogger(__name__)

# Kernel comm lives here; the kernel truncates it to 15 characters.
_PROC_COMM_PATH = "/proc/self/comm"
_KERNEL_COMM_LEN = 15


def _current_process_name() -> str:
    """Return the kernel comm of this process, falling back to argv[0]."""
    try:
        with open(_PROC_COMM_PATH, encoding="utf-8") as f:
            name = f.read().strip()
        if name:
            return name[:_KERNEL_COMM_LEN]
    except OSError:
        pass
    argv0 = sys.argv[0] if sys.argv else ""
    return os.path.basename(argv0)[:_KERNEL_COMM_LEN]


class SentinelInstrumentation:
    """
    Lightweight, non-blocking SDK for AI agents to report metadata.

    Usage:
        sentinel = SentinelInstrumentation(
            endpoint="http://sentinel-collector:9090",
            agent_name="my-rag-agent",
            model_name="gpt-4"
        )
        
        # Manual
        sentinel.report_event(prompt="Hello", output_length=100)
        
        # Decorator
        @sentinel.monitor
        def run_agent(prompt: str) -> str:
            return "response"
    """

    def __init__(
        self,
        endpoint: str = "http://localhost:9090",
        agent_name: str | None = None,
        model_name: str | None = None,
        max_workers: int = 1,
        token: str | None = None,
        process_name: str | None = None,
    ) -> None:
        """
        Initialize the Sentinel SDK.

        Args:
            endpoint: URL of the Sentinel collector (e.g., http://localhost:9090)
            agent_name: Logical name of the AI agent.
            model_name: Name of the LLM model used.
            max_workers: Number of background threads for sending telemetry.
            token: Bearer token for the collector (falls back to the
                SENTINEL_TELEMETRY_TOKEN environment variable).
            process_name: Process name reported with each event. Defaults to
                the kernel comm of this process (/proc/self/comm).
        """
        self.token = token or os.getenv("SENTINEL_TELEMETRY_TOKEN") or None
        self.endpoint = endpoint.rstrip("/") + "/events/ai"
        self.agent_name = agent_name or os.getenv("SENTINEL_AGENT_NAME", "unknown-agent")
        self.model_name = model_name or os.getenv("SENTINEL_MODEL_NAME")
        self.process_name = process_name or _current_process_name()
        
        # Kubernetes Downward API metadata (auto-detected if available)
        self.pod_name = os.getenv("POD_NAME") or os.getenv("HOSTNAME")
        self.namespace = os.getenv("POD_NAMESPACE")
        self.container_name = os.getenv("CONTAINER_NAME")
        
        # Background executor for non-blocking HTTP requests
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="sentinel-sdk"
        )

    def report_event(
        self,
        prompt: str | None = None,
        retrieved_chunks: int = 0,
        retrieved_sensitivity: float = 0.0,
        output_length: int = 0,
        agent_name: str | None = None,
        destinations: list[str] | None = None,
    ) -> None:
        """
        Submit an AI event to Sentinel asynchronously.
        Does not block the caller; failures are silently logged.
        agent_name overrides the constructor value for this call only.
        destinations lists the hosts the agent calls (e.g. "api.openai.com");
        it is sent only when non-empty.
        """
        payload = {
            "agent_name": agent_name or self.agent_name,
            "model_name": self.model_name,
            "prompt": prompt,
            "retrieved_chunks": retrieved_chunks,
            "retrieved_sensitivity": retrieved_sensitivity,
            "output_length": output_length,
            "pod_name": self.pod_name,
            "namespace": self.namespace,
            "container_name": self.container_name,
            "process_name": self.process_name,
        }
        
        # Drop None values to keep payload clean
        payload = {k: v for k, v in payload.items() if v is not None}
        if destinations:
            payload["destinations"] = list(destinations)
        
        self._executor.submit(self._send_payload, payload)

    def track_event(
        self,
        agent_name: str | None = None,
        prompt: str | None = None,
        retrieved_chunks: int = 0,
        retrieved_sensitivity: float = 0.0,
        output_length: int = 0,
        destinations: list[str] | None = None,
    ) -> None:
        """
        Documented alias of report_event that also accepts a per-call agent name.
        Falls back to the agent name given at construction time.
        """
        self.report_event(
            prompt=prompt,
            retrieved_chunks=retrieved_chunks,
            retrieved_sensitivity=retrieved_sensitivity,
            output_length=output_length,
            agent_name=agent_name,
            destinations=destinations,
        )

    def _send_payload(self, payload: dict[str, Any]) -> None:
        """Synchronously POST the payload (runs in background thread)."""
        resp = None
        try:
            headers = {"Authorization": f"Bearer {self.token}"} if self.token else None
            resp = requests.post(self.endpoint, json=payload, timeout=2.0, headers=headers)
            resp.raise_for_status()
        except requests.RequestException as e:
            err_msg = f"{e}"
            if resp is not None:
                err_msg += f" | Response body: {resp.text}"
            # We silently fail (log warning) to avoid crashing the AI agent
            logger.warning("Sentinel SDK failed to report event: %s", err_msg)

    def monitor(self, func: Callable) -> Callable:
        """
        Decorator to automatically trace a function that takes a 'prompt' kwarg or first arg
        and returns a string.

        Example:
            @sentinel.monitor
            def query_llm(prompt: str) -> str:
                return "LLM response"
        """
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            # Extract prompt (best effort)
            prompt = kwargs.get("prompt")
            if not prompt and args and isinstance(args[0], str):
                prompt = args[0]
                
            # We don't know chunks/sensitivity here easily without deeper integration,
            # but we can capture prompt and output length.
            
            try:
                result = func(*args, **kwargs)
                output_length = len(result) if isinstance(result, str) else 0
                
                self.report_event(
                    prompt=prompt,
                    output_length=output_length,
                )
                return result
                
            except Exception as e:
                # Still report the prompt even if it crashed (output=0)
                self.report_event(prompt=prompt, output_length=0)
                raise

        return wrapper

    def shutdown(self, wait: bool = True) -> None:
        """Cleanly shutdown the background thread pool."""
        self._executor.shutdown(wait=wait)


# Name used by the user-facing docs.
TelemetryClient = SentinelInstrumentation
