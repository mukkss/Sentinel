"""Deployment wiring for the optional telemetry bearer token."""

import os
import re

import yaml

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
COMPOSE_PATH = os.path.join(REPO_ROOT, "docker-compose.yml")
TOKEN_VAR = "SENTINEL_TELEMETRY_TOKEN"


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _worker_env() -> list[str]:
    compose = yaml.safe_load(_read(COMPOSE_PATH))
    env = compose["services"]["sentinel-worker"]["environment"]
    return list(env) if isinstance(env, list) else [f"{k}={v}" for k, v in env.items()]


def test_compose_worker_passes_telemetry_token_var():
    entries = _worker_env()
    assert f"{TOKEN_VAR}=${{{TOKEN_VAR}:-}}" in entries


def test_compose_has_no_literal_telemetry_token():
    for entry in _worker_env():
        if entry.startswith(f"{TOKEN_VAR}="):
            value = entry.split("=", 1)[1]
            assert value in ("", f"${{{TOKEN_VAR}:-}}"), f"literal token in compose: {entry}"
    assert not re.search(rf"{TOKEN_VAR}\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{{4,}}", _read(COMPOSE_PATH))
