import dataclasses
import hashlib
import logging

import joblib
import mlflow.sklearn
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

from config.settings import Settings, load_settings
from engines.access_engine import AccessEngine
from models.integrity import ModelIntegrityError, sha256_file, verify_file


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _settings_with(tmp_path, model_path, checksums=None):
    base = Settings()
    models = dataclasses.replace(
        base.models,
        access_model_path=str(model_path),
        access_model_registry_uri=None,
        mlflow_tracking_uri=None,
        model_checksums=checksums or {},
    )
    return dataclasses.replace(base, models=models)


def test_sha256_file_matches_hashlib(tmp_path):
    payload = b"model-bytes" * 100_000  # larger than one read chunk
    path = tmp_path / "model.joblib"
    path.write_bytes(payload)

    assert sha256_file(str(path)) == _sha256_bytes(payload)


def test_verify_file_passes_on_matching_hash(tmp_path):
    path = tmp_path / "model.joblib"
    path.write_bytes(b"abc")

    verify_file(str(path), _sha256_bytes(b"abc"))  # must not raise


def test_verify_file_raises_on_wrong_hash(tmp_path):
    path = tmp_path / "model.joblib"
    path.write_bytes(b"abc")

    with pytest.raises(ModelIntegrityError):
        verify_file(str(path), _sha256_bytes(b"tampered"))


def test_verify_file_raises_on_missing_file(tmp_path):
    with pytest.raises(ModelIntegrityError):
        verify_file(str(tmp_path / "does-not-exist.joblib"), _sha256_bytes(b""))


def test_verify_file_accepts_uppercase_expected_hash(tmp_path):
    path = tmp_path / "model.joblib"
    path.write_bytes(b"abc")

    verify_file(str(path), _sha256_bytes(b"abc").upper())  # must not raise


def test_access_engine_refuses_model_with_wrong_checksum(tmp_path, monkeypatch):
    model = IsolationForest(random_state=0).fit(np.random.RandomState(0).rand(50, 9))
    model_path = tmp_path / "access_model.joblib"
    joblib.dump(model, model_path)

    calls = []
    monkeypatch.setattr(
        mlflow.sklearn, "load_model", lambda uri: calls.append(uri) or model
    )

    settings = _settings_with(
        tmp_path, model_path, checksums={"access_model": "0" * 64}
    )

    with pytest.raises(ModelIntegrityError):
        AccessEngine(settings)
    assert calls == [], "model must not be deserialized when checksum mismatches"


def test_access_engine_loads_without_checksum_and_warns(tmp_path, caplog, monkeypatch):
    # mlflow.sklearn.save_model needs torchvision in this env (via skops -> transformers),
    # so the MLflow loader is stubbed; the no-checksum branch itself is real.
    model = IsolationForest(random_state=0).fit(np.random.RandomState(0).rand(50, 9))
    model_dir = tmp_path / "access_model"
    model_dir.mkdir()

    loaded_from = []
    monkeypatch.setattr(
        mlflow.sklearn, "load_model", lambda uri: loaded_from.append(uri) or model
    )

    settings = _settings_with(tmp_path, model_dir, checksums={})

    with caplog.at_level(logging.WARNING):
        engine = AccessEngine(settings)

    assert engine._model is model
    assert loaded_from == [str(model_dir)]
    assert any(
        "access_model" in r.getMessage() and "without integrity check" in r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING
    )


def test_settings_parses_model_checksums_from_env(monkeypatch):
    monkeypatch.setenv("SENTINEL_MODEL_SHA256", f"access_model={'AB' * 32},llm_baseline={'cd' * 32}")

    models = load_settings().models

    assert models.model_checksums == {
        "access_model": "ab" * 32,
        "llm_baseline": "cd" * 32,
    }
