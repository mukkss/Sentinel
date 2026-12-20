"""
Sentinel — Model download from Hugging Face Hub

Fetches production model files into MODEL_CACHE_DIR. Every file is verified
against its configured SHA-256 before it is placed at its final path, so no
engine can load an unverified file that this module wrote.

Rules (fail closed):
  - A file with a configured checksum is downloaded, copied to a temporary
    name, verified, and only then moved into place with os.replace.
  - A checksum mismatch deletes the downloaded file and raises
    ModelIntegrityError.
  - A file with no configured checksum is refused (ModelIntegrityError) unless
    SENTINEL_MODEL_ALLOW_UNVERIFIED=true, in which case it is downloaded with a
    warning.
  - A verified file already in the cache is not downloaded again.
  - huggingface_hub is imported only when a download is needed, so the default
    "local" provider does not require it.
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

from models.integrity import ModelIntegrityError, verify_file

logger = logging.getLogger(__name__)

# Checksum name (as used in SENTINEL_MODEL_SHA256) -> file name in the Hub repository.
MODEL_FILES: dict[str, str] = {
    "access_model": "access_model.joblib",
    "llm_baseline": "llm_baseline.joblib",
}


def _hub_download(repo_id: str, revision: str, filename: str) -> Path:
    try:
        from huggingface_hub import hf_hub_download  # lazy: optional dependency
    except ImportError as e:
        raise RuntimeError(
            "huggingface_hub is required when model_provider=huggingface. "
            "Install the optional extra: pip install 'sentinel[hf]'"
        ) from e
    return Path(hf_hub_download(repo_id=repo_id, filename=filename, revision=revision))


def _remove(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _fetch_one(name: str, filename: str, models) -> Path:
    cache = Path(models.model_cache_dir)
    dest = cache / filename
    expected = models.model_checksums.get(name)

    if expected is None:
        if not models.model_allow_unverified:
            logger.error(
                "Refusing to download model %s (%s): no SHA-256 configured. "
                "Set SENTINEL_MODEL_SHA256=%s=<sha256>, or SENTINEL_MODEL_ALLOW_UNVERIFIED=true "
                "to accept an unverified file.",
                name, filename, name,
            )
            raise ModelIntegrityError(f"No SHA-256 configured for model {name}; refusing download")
        logger.warning(
            "Downloading model %s (%s) as an unverified file: no SHA-256 is configured "
            "and SENTINEL_MODEL_ALLOW_UNVERIFIED=true.", name, filename,
        )
    elif dest.is_file():
        try:
            verify_file(dest, expected)
            logger.info("Cached and verified: %s", filename)
            return dest
        except ModelIntegrityError:
            logger.warning("Cached %s failed verification; re-downloading.", filename)
            _remove(dest)

    cache.mkdir(parents=True, exist_ok=True)
    downloaded = _hub_download(models.hf_repo, models.hf_revision, filename)
    part = cache / f".{filename}.part"
    try:
        shutil.copyfile(downloaded, part)
        if expected is not None:
            try:
                verify_file(part, expected)
            except ModelIntegrityError:
                logger.error("SHA-256 mismatch for downloaded %s; discarding it.", filename)
                raise
        os.replace(part, dest)
    finally:
        _remove(part)
        if downloaded != dest:
            _remove(downloaded)

    logger.info("Downloaded %s to %s", filename, dest)
    return dest


def ensure_models(models=None) -> dict[str, Path]:
    """
    Make the Hub model files available in models.model_cache_dir.

    No-op (returns {}) when models.model_provider is not "huggingface".
    Returns a mapping of checksum name to the verified final path.
    """
    if models is None:
        from config.settings import get_settings

        models = get_settings().models

    if models.model_provider != "huggingface":
        return {}

    return {name: _fetch_one(name, filename, models) for name, filename in MODEL_FILES.items()}
