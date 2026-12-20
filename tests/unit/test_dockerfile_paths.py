"""Every COPY source in the eBPF collector Dockerfile must exist in the repo."""

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "deployment" / "docker" / "Dockerfile.ebpf-collector"


def _copy_sources(dockerfile: Path) -> list[str]:
    sources: list[str] = []
    for raw in dockerfile.read_text().splitlines():
        line = raw.strip()
        if not line.upper().startswith("COPY "):
            continue
        tokens = line.split()[1:]
        if any(t.startswith("--from") for t in tokens):
            continue  # copies from another build stage, not the build context
        tokens = [t for t in tokens if not t.startswith("--")]
        sources.extend(tokens[:-1])  # last token is the destination
    return [s for s in sources if s not in (".", "./")]


def test_dockerfile_has_copy_sources():
    assert _copy_sources(DOCKERFILE), "expected at least one COPY source"


@pytest.mark.parametrize("source", _copy_sources(DOCKERFILE))
def test_copy_source_exists(source):
    assert (REPO_ROOT / source).exists(), f"COPY source missing from repo: {source}"
