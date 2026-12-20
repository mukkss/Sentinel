import joblib
import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

from config.settings import ModelConfig, Settings
from engines.access_engine import AccessEngine
from models.events import SecurityEvent


def _settings_with_access_model(path: str) -> Settings:
    settings = Settings()
    settings.models = ModelConfig(access_model_path=path)
    return settings


def test_access_engine_loads_bare_joblib_file(tmp_path):
    """A downloaded access_model.joblib (bare joblib, not an MLflow dir) must be loaded."""
    # AccessEngine._extract_features emits 9 columns, so train on 9.
    model = IsolationForest(random_state=0).fit(np.random.RandomState(0).rand(50, 9))
    model_file = tmp_path / "access_model.joblib"
    joblib.dump(model, model_file)

    engine = AccessEngine(_settings_with_access_model(str(model_file)))

    assert engine._model is not None
    event = SecurityEvent.from_dict({"outbound_ratio": 0.5, "read_then_send": False})
    risk = engine.compute_risk(event)
    assert isinstance(risk, float)
    assert 0.0 <= risk <= 1.0
