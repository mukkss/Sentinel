from pathlib import Path

from config.settings import ModelConfig, Settings
from pipeline import worker as worker_module


class _Recorder:
    """Stands in for a collaborator class; records the settings it was built with."""
    instances: list = []

    def __init__(self, settings):
        self.settings = settings
        type(self).instances.append(self)


def _patch_collaborators(monkeypatch):
    _Recorder.instances = []
    monkeypatch.setattr(worker_module, "setup_logging", lambda **kw: None)
    monkeypatch.setattr(worker_module, "log_versions", lambda: None)
    for name in ("SecurityPipeline", "EBPFReader", "TelemetryReceiver",
                 "EventCorrelator", "AlertDispatcher"):
        monkeypatch.setattr(worker_module, name, _Recorder)


def test_worker_uses_downloaded_model_paths(tmp_path, monkeypatch):
    """With MODEL_PROVIDER=huggingface, engines must get the paths ensure_models returned."""
    _patch_collaborators(monkeypatch)

    cache = tmp_path / "custom_cache"
    downloaded = {
        "access_model": cache / "access_model.joblib",
        "llm_baseline": cache / "llm_baseline.joblib",
    }
    calls = []

    def fake_ensure_models(models):
        calls.append(models)
        return downloaded

    monkeypatch.setattr(worker_module, "ensure_models", fake_ensure_models)

    settings = Settings()
    settings.models = ModelConfig(
        model_provider="huggingface",
        model_cache_dir=str(cache),
        access_model_path="/default/access_model",
        llm_baseline_path="/default/llm_baseline.pkl",
    )

    worker_module.SecurityWorker(settings)

    assert len(calls) == 1
    pipeline_settings = _Recorder.instances[0].settings
    assert pipeline_settings.models.access_model_path == str(downloaded["access_model"])
    assert pipeline_settings.models.llm_baseline_path == str(downloaded["llm_baseline"])
    # The caller's settings object is not mutated.
    assert settings.models.access_model_path == "/default/access_model"


def test_worker_keeps_configured_paths_for_local_provider(tmp_path, monkeypatch):
    """With MODEL_PROVIDER=local, ensure_models is not used and paths are unchanged."""
    _patch_collaborators(monkeypatch)
    monkeypatch.setattr(worker_module, "ensure_models", lambda models: {})

    settings = Settings()
    settings.models = ModelConfig(access_model_path="/local/access", llm_baseline_path="/local/llm")

    worker_module.SecurityWorker(settings)

    pipeline_settings = _Recorder.instances[0].settings
    assert pipeline_settings.models.access_model_path == "/local/access"
    assert pipeline_settings.models.llm_baseline_path == "/local/llm"
