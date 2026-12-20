"""Watch-only egress monitor: flags agent traffic to destinations not on the allowlist."""

import logging
import os
import sys

import pytest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "core"))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from config.settings import load_settings  # noqa: E402
from engines.egress_monitor import EgressFinding, EgressMonitor  # noqa: E402


def test_exact_allowed_host_returns_none():
    monitor = EgressMonitor(["api.openai.com"])
    assert monitor.check("agent-a", "api.openai.com", 443) is None


def test_unlisted_host_returns_finding_with_fields():
    monitor = EgressMonitor(["api.openai.com"])
    finding = monitor.check("agent-a", "evil.example.com", 8080)
    assert isinstance(finding, EgressFinding)
    assert finding.agent_name == "agent-a"
    assert finding.destination_host == "evil.example.com"
    assert finding.destination_port == 8080
    assert finding.reason == "not_in_allowlist"


def test_wildcard_matches_subdomain_but_not_bare_suffix():
    monitor = EgressMonitor(["*.svc.local"])
    assert monitor.check("agent-a", "a.svc.local", 80) is None
    assert monitor.check("agent-a", "svc.local", 80) is not None


def test_match_is_case_insensitive():
    monitor = EgressMonitor(["API.OpenAI.com"])
    assert monitor.check("agent-a", "api.openai.COM", 443) is None


def test_trailing_dot_ignored():
    monitor = EgressMonitor(["api.openai.com"])
    assert monitor.check("agent-a", "api.openai.com.", 443) is None


def test_empty_allowlist_never_reports():
    monitor = EgressMonitor([])
    assert monitor.check("agent-a", "anything.example.com", 443) is None
    assert monitor.findings_total == 0


def test_findings_total_increments_per_finding_only():
    monitor = EgressMonitor(["api.openai.com"])
    monitor.check("agent-a", "api.openai.com", 443)
    monitor.check("agent-a", "x.example.com", 443)
    monitor.check("agent-b", "y.example.com", None)
    assert monitor.findings_total == 2


def test_warning_logged_with_agent_and_host(caplog):
    monitor = EgressMonitor(["api.openai.com"])
    with caplog.at_level(logging.WARNING, logger="sentinel.egress"):
        monitor.check("agent-a", "evil.example.com", 443)
    records = [r for r in caplog.records if r.name == "sentinel.egress"]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    msg = records[0].getMessage()
    assert "agent-a" in msg
    assert "evil.example.com" in msg
    assert "watch-only, not blocked" in msg


def test_port_none_allowed_in_finding():
    monitor = EgressMonitor(["api.openai.com"])
    finding = monitor.check("agent-a", "evil.example.com", None)
    assert finding is not None
    assert finding.destination_port is None


def test_settings_parses_egress_allowlist(monkeypatch):
    monkeypatch.setenv("SENTINEL_EGRESS_ALLOWLIST", "a.com, *.b.io ")
    assert load_settings().egress.egress_allowlist == ["a.com", "*.b.io"]


def test_settings_empty_egress_allowlist_is_empty(monkeypatch):
    monkeypatch.setenv("SENTINEL_EGRESS_ALLOWLIST", "")
    assert load_settings().egress.egress_allowlist == []
