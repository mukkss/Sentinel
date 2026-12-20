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


def test_binary_socket_binds_to_configured_path(monkeypatch, tmp_path):
    """_run_binary_socket must bind() the configured path, not the default."""
    from unittest.mock import MagicMock

    custom = str(tmp_path / "custom.sock")
    monkeypatch.setenv("SENTINEL_EBPF_SOCKET_PATH", custom)
    monkeypatch.setattr("ingestion.ebpf_reader.os.makedirs", lambda *a, **k: None)
    monkeypatch.setattr("ingestion.ebpf_reader.os.remove", lambda *a, **k: None)

    reader = _reader_for_env()

    server = MagicMock(name="server")
    # Context manager for `with socket.socket(...) as server` yields the mock server.
    factory = MagicMock(name="socket_factory")
    factory.return_value.__enter__.return_value = server
    monkeypatch.setattr("ingestion.ebpf_reader.socket.socket", factory)

    def accept_then_stop():
        # End the accept loop immediately: stop the reader and signal an OSError.
        reader._stop.set()
        raise OSError("test: stop accept loop")

    server.accept.side_effect = accept_then_stop

    reader._run_binary_socket()

    server.bind.assert_called_once_with(custom)
