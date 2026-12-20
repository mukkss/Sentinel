import logging
import os
import sys

import pytest

CORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "core"))
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from utils.versions import get_version_report, log_versions  # noqa: E402


def test_report_includes_sentinel_and_mlflow_versions():
    report = get_version_report()
    assert "sentinel" in report
    assert "mlflow" in report
    assert report["mlflow"] == pytest.importorskip("mlflow").__version__


def test_log_versions_emits_mlflow_version(caplog):
    with caplog.at_level(logging.INFO, logger="sentinel.versions"):
        log_versions()
    mlflow_version = pytest.importorskip("mlflow").__version__
    assert f"mlflow={mlflow_version}" in caplog.text


def test_report_marks_missing_package_as_not_installed():
    report = get_version_report(packages=["definitely_not_a_real_pkg_xyz"])
    assert report["definitely_not_a_real_pkg_xyz"] == "not installed"
