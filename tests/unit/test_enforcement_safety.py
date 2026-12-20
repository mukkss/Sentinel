import os
import re
import sys

import pytest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CORE_DIR = os.path.join(REPO_ROOT, "core")
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from config.settings import EnforcementConfig, load_settings  # noqa: E402


def test_enforcement_config_defaults_to_dry_run():
    assert EnforcementConfig().dry_run is True


def test_settings_default_to_dry_run_when_env_unset(monkeypatch):
    monkeypatch.delenv("SENTINEL_ENFORCEMENT_DRY_RUN", raising=False)
    assert load_settings().enforcement.dry_run is True


def test_explicit_opt_in_disables_dry_run(monkeypatch):
    monkeypatch.setenv("SENTINEL_ENFORCEMENT_DRY_RUN", "false")
    assert load_settings().enforcement.dry_run is False


@pytest.mark.parametrize(
    "relpath",
    [
        "deployment/k8s/worker/deployment.yaml",
        "deployment/docker/Dockerfile.worker",
    ],
)
def test_shipped_manifests_do_not_enable_live_enforcement(relpath):
    text = open(os.path.join(REPO_ROOT, relpath), encoding="utf-8").read()
    match = re.search(r"SENTINEL_ENFORCEMENT_DRY_RUN[\s\S]{0,60}?\b(true|false)\b", text, re.IGNORECASE)
    assert match, f"{relpath} must set SENTINEL_ENFORCEMENT_DRY_RUN explicitly"
    assert match.group(1).lower() == "true", (
        f"{relpath} enables live enforcement; default must be dry-run"
    )


def test_protected_namespaces_include_control_plane_defaults(monkeypatch):
    monkeypatch.delenv("SENTINEL_PROTECTED_NAMESPACES", raising=False)
    ns = load_settings().enforcement.protected_namespaces
    assert "kube-system" in ns
    assert "sentinel-system" in ns
