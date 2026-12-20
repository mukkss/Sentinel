"""Unit tests for engines.enforcement_engine.EnforcementEngine.

os.kill is replaced with a recorder so no real process is ever signalled.
The Kubernetes path is a stub in the engine; these tests assert it is never
reached for protected namespaces or in dry-run mode.
"""

import dataclasses
import logging
import signal

import pytest

from config.settings import Settings
from engines import enforcement_engine as enforcement_module
from engines.enforcement_engine import EnforcementEngine
from models.enforcement import EnforcementAction
from models.verdict import SecurityVerdict


@pytest.fixture
def kill_calls(monkeypatch):
    calls: list[tuple[int, int]] = []
    monkeypatch.setattr(enforcement_module.os, "kill", lambda pid, sig: calls.append((pid, sig)))
    return calls


def _settings(**enforcement_overrides) -> Settings:
    settings = Settings()
    settings.enforcement = dataclasses.replace(settings.enforcement, **enforcement_overrides)
    return settings


def _block_verdict(pid: int | None = 4242, namespace: str = "default") -> SecurityVerdict:
    return SecurityVerdict(
        event_id="abcdef12-3456",
        action="BLOCK",
        final_risk=0.95,
        risk_level="HIGH",
        triggered_rule="block_exfiltration_behavior",
        namespace=namespace,
        pod_name="rag-bot-7f9",
        agent_name="rag-bot",
        target_pid=pid,
    )


def _action_names(result):
    return [r.action for r in result.action_records]


# ── Dry-run ─────────────────────────────────────────────────────────

def test_dry_run_never_kills_process(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=True))

    result = engine.enforce(_block_verdict(pid=4242))

    assert kill_calls == []
    assert result.process_killed == 4242  # recorded as intent only
    assert EnforcementAction.KILL_PROCESS in _action_names(result)


def test_dry_run_does_not_isolate_pod(caplog):
    engine = EnforcementEngine(_settings(dry_run=True))

    with caplog.at_level(logging.WARNING):
        result = engine.enforce(_block_verdict(pid=None))

    assert "DRY-RUN: Would isolate pod default/rag-bot-7f9" in caplog.text
    assert all(r.success for r in result.action_records)
    assert engine.is_dry_run is True


def test_real_mode_sends_sigterm_to_unprotected_pid(kill_calls):
    # Positive control: proves the kill recorder is actually reached when allowed.
    engine = EnforcementEngine(_settings(dry_run=False))

    result = engine.enforce(_block_verdict(pid=4242))

    assert kill_calls == [(4242, signal.SIGTERM)]
    assert result.process_killed == 4242


# ── Protected PIDs and namespaces (dry_run=False) ───────────────────

def test_protected_pid_is_never_killed_even_when_not_dry_run(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=False, protected_pids=[1]))

    result = engine.enforce(_block_verdict(pid=1))

    assert kill_calls == []
    assert result.process_killed is None
    failed = [r for r in result.action_records if r.action == EnforcementAction.KILL_PROCESS]
    assert failed and failed[0].success is False
    assert "protected" in failed[0].error_message


def test_protected_namespace_is_never_isolated_even_when_not_dry_run():
    engine = EnforcementEngine(_settings(
        dry_run=False, protected_namespaces=["kube-system", "sentinel-system"]
    ))

    result = engine.enforce(_block_verdict(pid=None, namespace="kube-system"))

    assert result.pod_isolated is None
    failed = [r for r in result.action_records if r.action == EnforcementAction.ISOLATE_POD]
    assert failed and failed[0].success is False
    assert "protected" in failed[0].error_message


def test_destructive_actions_disabled_blocks_kill(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=False, allow_destructive_actions=False))

    result = engine.enforce(_block_verdict(pid=4242))

    assert kill_calls == []
    assert result.process_killed is None


def test_allow_verdict_never_triggers_kill_even_with_pid(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=False))
    verdict = _block_verdict(pid=4242)
    verdict.action = "ALLOW"

    result = engine.enforce(verdict)

    assert kill_calls == []
    assert _action_names(result) == [EnforcementAction.PASSTHROUGH]


def test_review_verdict_never_triggers_kill_even_with_pid(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=False))
    verdict = _block_verdict(pid=4242)
    verdict.action = "REVIEW"

    engine.enforce(verdict)

    assert kill_calls == []


# ── Handler failure isolation ───────────────────────────────────────

def test_failing_custom_handler_is_recorded_and_does_not_abort_chain():
    engine = EnforcementEngine(_settings(dry_run=True))
    ran_after = []

    def boom(verdict, result):
        raise RuntimeError("siem down")

    def after(verdict, result):
        ran_after.append(True)

    engine.add_handler("BLOCK", boom)
    engine.add_handler("BLOCK", after)

    result = engine.enforce(_block_verdict(pid=None))

    assert ran_after == [True]
    errors = [r for r in result.action_records if not r.success]
    assert any("siem down" in (r.error_message or "") for r in errors)


# ── eBPF target PID (SecurityVerdict.target_pid) ────────────────────

def _block_target(target_pid: int | None) -> SecurityVerdict:
    return SecurityVerdict(
        event_id="feedface-0001",
        action="BLOCK",
        final_risk=0.95,
        risk_level="HIGH",
        triggered_rule="block_exfiltration_behavior",
        namespace="default",
        target_pid=target_pid,
    )


def test_block_with_unprotected_target_pid_sends_sigterm(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=False, allow_destructive_actions=True))

    result = engine.enforce(_block_target(4242))

    assert kill_calls == [(4242, signal.SIGTERM)]
    assert result.process_killed == 4242


def test_block_with_protected_target_pid_is_never_killed(kill_calls):
    engine = EnforcementEngine(_settings(
        dry_run=False, allow_destructive_actions=True, protected_pids=[1]
    ))

    result = engine.enforce(_block_target(1))

    assert kill_calls == []
    assert result.process_killed is None


def test_block_without_target_pid_kills_nothing_and_says_so(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=False, allow_destructive_actions=True))

    result = engine.enforce(_block_target(None))

    assert kill_calls == []
    assert result.process_killed is None
    assert result.kill_skipped_reason == "no target PID"


def test_dry_run_block_with_target_pid_never_kills(kill_calls):
    engine = EnforcementEngine(_settings(dry_run=True, allow_destructive_actions=True))

    engine.enforce(_block_target(4242))

    assert kill_calls == []


def test_legacy_private_attribute_does_not_enable_kill(kill_calls):
    # Guards against the old getattr('_target_pid') hack coming back: only the
    # typed SecurityVerdict.target_pid field may name a process to terminate.
    engine = EnforcementEngine(_settings(dry_run=False, allow_destructive_actions=True))
    verdict = _block_target(None)
    verdict._target_pid = 4242

    result = engine.enforce(verdict)

    assert kill_calls == []
    assert result.process_killed is None
