"""EBPFReader must honor SENTINEL_EBPF_SOCKET_PATH in binary_socket mode."""

import dataclasses

from config.settings import load_settings
from ingestion.ebpf_reader import EBPFReader

DEFAULT_SOCKET = "/var/run/sentinel/ebpf.sock"


def _reader_for_env() -> EBPFReader:
    settings = load_settings()
    settings.ingest = dataclasses.replace(settings.ingest, ebpf_source="binary_socket")
    return EBPFReader(settings)


def test_reader_uses_configured_socket_path(monkeypatch, tmp_path):
    custom = str(tmp_path / "custom.sock")
    monkeypatch.setenv("SENTINEL_EBPF_SOCKET_PATH", custom)

    reader = _reader_for_env()

    assert reader.socket_path == custom


def test_reader_default_socket_path_when_env_unset(monkeypatch):
    monkeypatch.delenv("SENTINEL_EBPF_SOCKET_PATH", raising=False)

    reader = _reader_for_env()

    assert reader.socket_path == DEFAULT_SOCKET
