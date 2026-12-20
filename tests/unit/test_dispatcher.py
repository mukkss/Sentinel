"""Unit tests for pipeline.dispatcher.AlertDispatcher."""

import logging

from config.settings import Settings
from models.enforcement import EnforcementResult
from models.verdict import SecurityVerdict
from pipeline.dispatcher import AlertDispatcher
from pipeline.processor import PipelineResult


def _result() -> PipelineResult:
    verdict = SecurityVerdict(
        event_id="evt-0001",
        final_risk=0.9,
        risk_level="HIGH",
        action="BLOCK",
        triggered_rule="block_exfiltration_behavior",
        agent_name="rag-bot",
        namespace="default",
        pod_name="rag-bot-7f9",
    )
    return PipelineResult(
        verdict=verdict,
        enforcement=EnforcementResult(event_id="evt-0001", verdict_action="BLOCK"),
    )


def test_custom_handler_receives_the_pipeline_result():
    dispatcher = AlertDispatcher(Settings())
    received = []
    dispatcher.add_handler(received.append)
    result = _result()

    dispatcher.dispatch(result)

    assert received == [result]


def test_handlers_run_in_registration_order():
    dispatcher = AlertDispatcher(Settings())
    order = []

    def first(_):
        order.append("first")

    def second(_):
        order.append("second")

    dispatcher.add_handler(first)
    dispatcher.add_handler(second)

    dispatcher.dispatch(_result())

    assert order == ["first", "second"]


def test_handler_exception_does_not_stop_later_handlers(caplog):
    dispatcher = AlertDispatcher(Settings())
    reached = []

    def broken_slack_handler(_):
        raise ConnectionError("webhook unreachable")

    def siem_handler(result):
        reached.append(result.verdict.event_id)

    dispatcher.add_handler(broken_slack_handler)
    dispatcher.add_handler(siem_handler)

    with caplog.at_level(logging.ERROR, logger="pipeline.dispatcher"):
        dispatcher.dispatch(_result())

    assert reached == ["evt-0001"]
    assert "broken_slack_handler" in caplog.text
    assert "webhook unreachable" in caplog.text


def test_exception_in_built_in_handler_does_not_stop_custom_handler(monkeypatch):
    import pipeline.dispatcher as dispatcher_module

    def explode(result):
        raise RuntimeError("metrics backend down")

    monkeypatch.setattr(dispatcher_module, "record_verdict_metrics", explode)
    dispatcher = AlertDispatcher(Settings())
    reached = []
    dispatcher.add_handler(reached.append)

    dispatcher.dispatch(_result())

    assert len(reached) == 1


def test_dispatch_records_latency_on_result_for_prometheus():
    dispatcher = AlertDispatcher(Settings())
    result = _result()

    dispatcher.dispatch(result, latency_ms=250.0)

    assert getattr(result, "_latency_ms") == 250.0
