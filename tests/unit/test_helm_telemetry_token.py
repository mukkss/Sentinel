"""Helm chart wiring for the optional telemetry token sourced from a Secret."""

import os
import re

import yaml

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CHART_DIR = os.path.join(REPO_ROOT, "deployment", "helm", "sentinel")
VALUES_PATH = os.path.join(CHART_DIR, "values.yaml")
CHART_PATH = os.path.join(CHART_DIR, "Chart.yaml")
DEPLOYMENT_PATH = os.path.join(CHART_DIR, "templates", "deployment.yaml")
TOKEN_VAR = "SENTINEL_TELEMETRY_TOKEN"
SECRET_KEY_RE = re.compile(r"(?i)token|password|passwd|apikey|secret")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _values() -> dict:
    return yaml.safe_load(_read(VALUES_PATH))


def _walk(node, path=()):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk(value, path + (str(key),))
    else:
        yield path, node


def test_chart_yaml_exists():
    assert os.path.isfile(CHART_PATH)


def test_values_declare_telemetry_secret_reference():
    telemetry = _values()["telemetry"]
    assert "existingSecret" in telemetry
    assert telemetry["existingSecret"] == ""
    assert telemetry["existingSecretKey"] == "token"


def test_values_have_no_literal_secret_values():
    for path, value in _walk(_values()):
        if "existing" in path[-1].lower():
            continue  # names of Secret references, not secret material
        if SECRET_KEY_RE.search(path[-1]):
            assert value in ("", None), f"literal secret-like value at {'.'.join(path)}"


def test_deployment_guards_token_env_on_existing_secret():
    text = _read(DEPLOYMENT_PATH)
    block = re.search(
        r"\{\{-?\s*if\s+\.Values\.telemetry\.existingSecret\s*-?\}\}(.*?)\{\{-?\s*end\s*-?\}\}",
        text,
        re.DOTALL,
    )
    assert block, "no `if .Values.telemetry.existingSecret` block in deployment.yaml"
    body = block.group(1)
    assert TOKEN_VAR in body
    assert "secretKeyRef" in body
    assert ".Values.telemetry.existingSecret" in body
    assert ".Values.telemetry.existingSecretKey" in body


def test_deployment_has_no_literal_token_value():
    assert not re.search(rf"{TOKEN_VAR}\s*\n\s*value:", _read(DEPLOYMENT_PATH))
