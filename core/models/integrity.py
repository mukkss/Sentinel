"""
Sentinel — Model file integrity

Verifies SHA-256 checksums of model files before they are deserialized.
Pickle-based formats execute code on load, so a tampered file must be
rejected before any loader touches it.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os

_CHUNK_SIZE = 1024 * 1024


class ModelIntegrityError(RuntimeError):
    """Raised when a model file is missing or its checksum does not match."""


def sha256_file(path: str | os.PathLike) -> str:
    """Return the lowercase hex SHA-256 digest of a file, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_file(path: str | os.PathLike, expected_sha256: str) -> None:
    """
    Raise ModelIntegrityError unless the file exists and its SHA-256 matches.
    The expected digest is compared case-insensitively.
    """
    if not os.path.isfile(path):
        raise ModelIntegrityError(f"Model file not found or not a regular file: {path}")

    actual = sha256_file(path)
    if not hmac.compare_digest(actual, expected_sha256.strip().lower()):
        raise ModelIntegrityError(
            f"SHA-256 mismatch for model file {path}: expected {expected_sha256}, got {actual}"
        )


def check_model_file(name: str, path: str | os.PathLike, checksums: dict[str, str]) -> None:
    """
    Enforce the configured checksum for a model file before it is loaded.
    If no checksum is configured for `name`, log a warning and continue,
    so existing deployments keep working.
    """
    expected = checksums.get(name)
    if expected is None:
        logging.getLogger(__name__).warning(
            f"Model {name} loaded without integrity check (no SENTINEL_MODEL_SHA256 entry)."
        )
        return
    verify_file(path, expected)
