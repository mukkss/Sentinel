"""Shared setup for the integration tests."""

import os

import pytest

EMBED_MODEL_REPO = "sentence-transformers/all-MiniLM-L6-v2"


def _embed_model_cached() -> bool:
    """True when the sentence-transformers weights are already in the local HF cache."""
    from huggingface_hub import try_to_load_from_cache

    return isinstance(try_to_load_from_cache(EMBED_MODEL_REPO, "config.json"), str)


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "requires_embed_model: needs the cached sentence-transformers embedding model",
    )
    if _embed_model_cached():
        # Load the cached model without network calls (a stale HF token otherwise
        # makes sentence-transformers fail with 401 even though the weights exist).
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        import huggingface_hub.constants as hf_constants

        hf_constants.HF_HUB_OFFLINE = True


def pytest_runtest_setup(item):
    if item.get_closest_marker("requires_embed_model") and not _embed_model_cached():
        pytest.skip(
            f"{EMBED_MODEL_REPO} is not in the local Hugging Face cache; "
            "download it once with network access to run this test"
        )
