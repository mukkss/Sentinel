import dataclasses
import hashlib
import logging
import sys
import types

import pytest

from config.settings import ModelConfig, Settings
from models.integrity import ModelIntegrityError
from models.model_downloader import ensure_models

PAYLOAD = b"model-bytes" * 1000
GOOD_SHA = hashlib.sha256(PAYLOAD).hexdigest()
ACCESS = "access_model.joblib"
BASELINE = "llm_baseline.joblib"
BOTH_GOOD = {"access_model": GOOD_SHA, "llm_baseline": GOOD_SHA}


def _cfg(tmp_path, **overrides):
    base = ModelConfig(
        model_provider="huggingface",
        hf_repo="org/repo",
        hf_revision="main",
        model_cache_dir=str(tmp_path / "cache"),
    )
    return dataclasses.replace(base, **overrides)


@pytest.fixture
def fake_hub(monkeypatch, tmp_path):
    """Install a fake huggingface_hub module whose hf_hub_download writes bytes to a path."""
    calls = []
    state = {"payload": PAYLOAD}

    def hf_hub_download(repo_id, filename, revision):
        calls.append({"repo_id": repo_id, "filename": filename, "revision": revision})
        src = tmp_path / "hub" / filename
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_bytes(state["payload"])
        return str(src)

    module = types.ModuleType("huggingface_hub")
    module.hf_hub_download = hf_hub_download
    monkeypatch.setitem(sys.modules, "huggingface_hub", module)
    return types.SimpleNamespace(calls=calls, state=state)


def test_correct_checksum_places_file_at_final_path(tmp_path, fake_hub):
    cfg = _cfg(tmp_path, model_checksums=BOTH_GOOD)

    resolved = ensure_models(cfg)

    final = tmp_path / "cache" / ACCESS
    assert final.read_bytes() == PAYLOAD
    assert resolved["access_model"] == final
    assert [c["filename"] for c in fake_hub.calls] == [ACCESS, BASELINE]
    assert all(c["repo_id"] == "org/repo" and c["revision"] == "main" for c in fake_hub.calls)
    assert not list((tmp_path / "cache").glob("*.part"))


def test_wrong_checksum_raises_and_leaves_no_final_file(tmp_path, fake_hub):
    bad = hashlib.sha256(b"other").hexdigest()
    cfg = _cfg(tmp_path, model_checksums={"access_model": bad, "llm_baseline": bad})

    with pytest.raises(ModelIntegrityError):
        ensure_models(cfg)

    cache = tmp_path / "cache"
    assert not (cache / ACCESS).exists()
    assert not list(cache.glob("*.part"))
    assert not (tmp_path / "hub" / ACCESS).exists()


def test_missing_checksum_refused_by_default(tmp_path, fake_hub, caplog):
    cfg = _cfg(tmp_path)  # no checksums, allow_unverified defaults to False

    with caplog.at_level(logging.ERROR):
        with pytest.raises(ModelIntegrityError):
            ensure_models(cfg)

    assert fake_hub.calls == []
    assert not (tmp_path / "cache" / ACCESS).exists()
    assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_allow_unverified_downloads_with_warning(tmp_path, fake_hub, caplog):
    cfg = _cfg(tmp_path, model_allow_unverified=True)

    with caplog.at_level(logging.WARNING):
        resolved = ensure_models(cfg)

    assert (tmp_path / "cache" / ACCESS).read_bytes() == PAYLOAD
    assert resolved["access_model"] == tmp_path / "cache" / ACCESS
    assert len(fake_hub.calls) == 2
    assert any(r.levelno == logging.WARNING and "unverified" in r.getMessage() for r in caplog.records)


def test_already_present_verified_file_skips_download(tmp_path, fake_hub):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / ACCESS).write_bytes(PAYLOAD)
    (cache / BASELINE).write_bytes(PAYLOAD)
    cfg = _cfg(tmp_path, model_checksums=BOTH_GOOD)

    resolved = ensure_models(cfg)

    assert fake_hub.calls == []
    assert resolved["access_model"] == cache / ACCESS


def test_local_provider_is_noop_and_never_imports_hub(tmp_path, monkeypatch):
    # Block the import entirely: any attempt to load huggingface_hub would raise ImportError.
    monkeypatch.setitem(sys.modules, "huggingface_hub", None)
    cfg = _cfg(tmp_path, model_provider="local")

    assert ensure_models(cfg) == {}
    assert not (tmp_path / "cache").exists()


def test_settings_default_provider_is_local():
    assert Settings().models.model_provider == "local"
    assert Settings().models.model_allow_unverified is False
