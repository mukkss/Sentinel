"""
Sentinel Configuration System

Centralizes all configuration for the Sentinel platform.
Supports three layers of configuration (lowest → highest priority):

  1. Hardcoded defaults (in this file)
  2. YAML config files (fusion_config.yaml)
  3. Environment variables (for Kubernetes deployment overrides)

Usage:
    from config.settings import get_settings

    settings = get_settings()
    print(settings.access_model_path)
"""

from __future__ import annotations

import os
import yaml
from dataclasses import dataclass, field
from pathlib import Path


# ── Resolve project paths ──────────────────────────────────────────
# CONFIG_DIR = core/config/
CONFIG_DIR = Path(__file__).resolve().parent
# CORE_DIR = core/
CORE_DIR = CONFIG_DIR.parent
# PROJECT_ROOT = Sentinel/
PROJECT_ROOT = CORE_DIR.parent


def _env(key: str, default: str | None = None) -> str | None:
    """Read an environment variable, returning default if unset or empty."""
    val = os.environ.get(key, "")
    return val if val else default


def _env_int(key: str, default: int) -> int:
    val = _env(key)
    return int(val) if val is not None else default


def _env_float(key: str, default: float) -> float:
    val = _env(key)
    return float(val) if val is not None else default


def _parse_checksums(val: str | None) -> dict[str, str]:
    """Parse "name=hex,name2=hex" into a dict. Malformed entries raise, so a typo cannot disable a check."""
    checksums: dict[str, str] = {}
    if not val:
        return checksums
    for entry in val.split(","):
        entry = entry.strip()
        if not entry:
            continue
        name, sep, digest = entry.partition("=")
        if not sep or not name.strip() or not digest.strip():
            raise ValueError(f"Invalid SENTINEL_MODEL_SHA256 entry: {entry!r} (expected name=sha256)")
        checksums[name.strip()] = digest.strip().lower()
    return checksums


def _env_bool(key: str, default: bool) -> bool:
    val = _env(key)
    if val is None:
        return default
    return val.lower() in ("1", "true", "yes")


# ─────────────────────────────────────────────────────────────────────
# Configuration Dataclasses
# ─────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ModelConfig:
    """Paths and settings for ML model loading."""

    # Access anomaly model (Isolation Forest via MLflow)
    access_model_path: str = ""

    # LLM baseline vector (Sentence Transformer)
    llm_baseline_path: str = ""

    # Sentence Transformer model for prompt embedding
    embed_model_name: str = "all-MiniLM-L6-v2"

    # MLflow tracking URI (when using model registry instead of local paths)
    mlflow_tracking_uri: str | None = None
    access_model_registry_uri: str | None = None  # e.g. "models:/access-risk-model/Production"
    llm_baseline_registry_uri: str | None = None   # e.g. "models:/llm-baseline-model/Production"

    # Expected SHA-256 per local model file, keyed by model name
    # ("access_model", "llm_baseline"). Set via SENTINEL_MODEL_SHA256.
    model_checksums: dict[str, str] = field(default_factory=dict)

    # Model distribution from Hugging Face Hub. "local" (default) uses files already on disk.
    model_provider: str = "local"                  # "huggingface" or "local"
    hf_repo: str = ""                              # Hub repository ID
    hf_revision: str = "main"                      # Branch or tag on the Hub
    model_cache_dir: str = ""                      # Directory for downloaded, verified files
    # Permit files without a configured SHA-256 to be downloaded (logged as a warning).
    # Default false: unverified model files are refused.
    model_allow_unverified: bool = False


@dataclass(frozen=True)
class FusionConfig:
    """Weights for the risk fusion engine."""
    access_weight: float = 0.4
    ai_weight: float = 0.4
    sensitivity_weight: float = 0.2

    # Correlation escalation: bonus added when both access and AI risk exceed thresholds
    correlation_threshold: float = 0.7
    correlation_bonus: float = 0.15

    # Risk level thresholds
    low_threshold: float = 0.4
    high_threshold: float = 0.7


@dataclass(frozen=True)
class PipelineConfig:
    """Pipeline and worker settings."""

    # Policy rules file
    policy_rules_path: str = ""

    # eBPF telemetry window size (seconds)
    ebpf_window_size_seconds: int = 1

    # Event correlation settings
    correlation_window_seconds: int = 5

    # Worker settings
    worker_batch_size: int = 32
    worker_poll_interval_seconds: float = 0.5


@dataclass(frozen=True)
class ObservabilityConfig:
    """Prometheus and logging settings."""

    # Prometheus metrics HTTP port
    metrics_port: int = 8000

    # Structured logging
    log_level: str = "INFO"
    log_format: str = "json"   # "json" or "console"

    # Enable Prometheus metrics export
    metrics_enabled: bool = True


@dataclass(frozen=True)
class IngestConfig:
    """Ingestion endpoint settings."""

    # AI event receiver
    receiver_host: str = "0.0.0.0"
    receiver_port: int = 9090

    # eBPF telemetry source
    # "file" = tail CSV, "subprocess" = run bpftrace, "binary_socket" = binary records over Unix socket
    ebpf_source: str = "file"
    ebpf_file_path: str = ""      # Path to runtime_raw_events.csv (file mode)
    ebpf_socket_path: str = ""    # Path to Unix socket (binary_socket mode)

    # Shared bearer token required on telemetry endpoints (None = unauthenticated)
    telemetry_auth_token: str | None = None


@dataclass(frozen=True)
class EnforcementConfig:
    """Safety and enforcement settings."""
    dry_run: bool = True
    protected_namespaces: list[str] = field(default_factory=lambda: ["kube-system", "sentinel-system"])
    protected_pids: list[int] = field(default_factory=lambda: [1])
    allow_destructive_actions: bool = True


@dataclass(frozen=True)
class EgressConfig:
    """Watch-only egress monitoring. Empty allowlist = monitoring idle."""

    # Approved destination hosts ("host" or "*.suffix"). Set via SENTINEL_EGRESS_ALLOWLIST.
    egress_allowlist: list[str] = field(default_factory=list)


@dataclass
class Settings:
    """
    Top-level settings container.
    Aggregates all sub-configurations into a single object.
    """
    models: ModelConfig = field(default_factory=ModelConfig)
    fusion: FusionConfig = field(default_factory=FusionConfig)
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)
    enforcement: EnforcementConfig = field(default_factory=EnforcementConfig)
    observability: ObservabilityConfig = field(default_factory=ObservabilityConfig)
    ingest: IngestConfig = field(default_factory=IngestConfig)
    egress: EgressConfig = field(default_factory=EgressConfig)


# ─────────────────────────────────────────────────────────────────────
# Settings Loader
# ─────────────────────────────────────────────────────────────────────

def _load_fusion_yaml() -> dict:
    """Load fusion weights from YAML, returning empty dict if file missing."""
    fusion_path = CONFIG_DIR / "fusion_config.yaml"
    if fusion_path.exists():
        with open(fusion_path) as f:
            data = yaml.safe_load(f) or {}
        return data.get("risk_fusion", {})
    return {}


def load_settings() -> Settings:
    """
    Build a Settings object by layering:
      1. Hardcoded defaults
      2. YAML config files
      3. Environment variable overrides
    """

    # ── Load YAML configs ───────────────────────────────────────────
    fusion_yaml = _load_fusion_yaml()

    # ── Model Config ────────────────────────────────────────────────
    default_access_path = str(PROJECT_ROOT / "models" / "access_model")
    default_llm_path = str(PROJECT_ROOT / "models" / "llm_baseline.pkl")

    models = ModelConfig(
        access_model_path=_env("SENTINEL_ACCESS_MODEL_PATH", default_access_path),
        llm_baseline_path=_env("SENTINEL_LLM_BASELINE_PATH", default_llm_path),
        embed_model_name=_env("SENTINEL_EMBED_MODEL", "all-MiniLM-L6-v2"),
        mlflow_tracking_uri=_env("MLFLOW_TRACKING_URI"),
        access_model_registry_uri=_env("SENTINEL_ACCESS_REGISTRY_URI"),
        llm_baseline_registry_uri=_env("SENTINEL_LLM_REGISTRY_URI"),
        model_checksums=_parse_checksums(_env("SENTINEL_MODEL_SHA256")),
        model_provider=(_env("MODEL_PROVIDER", "local") or "local").lower(),
        hf_repo=_env("HF_REPO", "mukkss/sentinel-models"),
        hf_revision=_env("HF_REVISION", "main"),
        model_cache_dir=_env("MODEL_CACHE_DIR", str(PROJECT_ROOT / "models")),
        model_allow_unverified=_env_bool("SENTINEL_MODEL_ALLOW_UNVERIFIED", False),
    )

    # ── Fusion Config ───────────────────────────────────────────────
    fusion = FusionConfig(
        access_weight=_env_float(
            "SENTINEL_FUSION_ACCESS_WEIGHT",
            fusion_yaml.get("access_weight", 0.4),
        ),
        ai_weight=_env_float(
            "SENTINEL_FUSION_AI_WEIGHT",
            fusion_yaml.get("llm_weight", 0.4),
        ),
        sensitivity_weight=_env_float(
            "SENTINEL_FUSION_SENSITIVITY_WEIGHT",
            fusion_yaml.get("sensitivity_weight", 0.2),
        ),
        correlation_threshold=_env_float(
            "SENTINEL_FUSION_CORRELATION_THRESHOLD",
            fusion_yaml.get("correlation_threshold", 0.7),
        ),
        correlation_bonus=_env_float(
            "SENTINEL_FUSION_CORRELATION_BONUS",
            fusion_yaml.get("correlation_bonus", 0.15),
        ),
        low_threshold=_env_float(
            "SENTINEL_FUSION_LOW_THRESHOLD",
            fusion_yaml.get("low_threshold", 0.4),
        ),
        high_threshold=_env_float(
            "SENTINEL_FUSION_HIGH_THRESHOLD",
            fusion_yaml.get("high_threshold", 0.7),
        ),
    )

    # ── Pipeline Config ─────────────────────────────────────────────
    default_rules_path = str(CONFIG_DIR / "rules.yaml")

    pipeline = PipelineConfig(
        policy_rules_path=_env("SENTINEL_POLICY_RULES_PATH", default_rules_path),
        ebpf_window_size_seconds=_env_int("SENTINEL_EBPF_WINDOW_SIZE", 1),
        correlation_window_seconds=_env_int("SENTINEL_CORRELATION_WINDOW", 5),
        worker_batch_size=_env_int("SENTINEL_WORKER_BATCH_SIZE", 32),
        worker_poll_interval_seconds=_env_float("SENTINEL_WORKER_POLL_INTERVAL", 0.5),
    )

    # ── Enforcement Config (Safety Controls) ────────────────────────
    # Parse comma-separated lists
    def _parse_list(val: str | None) -> list[str]:
        if not val:
            return []
        return [v.strip() for v in val.split(",") if v.strip()]

    protected_namespaces_str = _env("SENTINEL_PROTECTED_NAMESPACES", "kube-system,sentinel-system")
    protected_pids_str = _env("SENTINEL_PROTECTED_PIDS", "1")

    enforcement = EnforcementConfig(
        dry_run=_env_bool("SENTINEL_ENFORCEMENT_DRY_RUN", True),
        protected_namespaces=_parse_list(protected_namespaces_str),
        protected_pids=[int(p) for p in _parse_list(protected_pids_str) if p.isdigit()],
        allow_destructive_actions=_env_bool("SENTINEL_ALLOW_DESTRUCTIVE", True),
    )

    # ── Observability Config ────────────────────────────────────────
    observability = ObservabilityConfig(
        metrics_port=_env_int("SENTINEL_METRICS_PORT", 8000),
        log_level=_env("SENTINEL_LOG_LEVEL", "INFO"),
        log_format=_env("SENTINEL_LOG_FORMAT", "json"),
        metrics_enabled=_env_bool("SENTINEL_METRICS_ENABLED", True),
    )

    # ── Ingest Config ───────────────────────────────────────────────
    default_ebpf_file = str(PROJECT_ROOT / "data" / "runtime_raw_events.csv")

    ingest = IngestConfig(
        receiver_host=_env("SENTINEL_RECEIVER_HOST", "0.0.0.0"),
        receiver_port=_env_int("SENTINEL_RECEIVER_PORT", 9090),
        ebpf_source=_env("SENTINEL_EBPF_SOURCE", "file"),
        ebpf_file_path=_env("SENTINEL_EBPF_FILE_PATH", default_ebpf_file),
        ebpf_socket_path=_env("SENTINEL_EBPF_SOCKET_PATH", "/var/run/sentinel/ebpf.sock"),
        telemetry_auth_token=_env("SENTINEL_TELEMETRY_TOKEN"),
    )

    # ── Egress Config (watch-only) ──────────────────────────────────
    egress = EgressConfig(
        egress_allowlist=[h.strip() for h in (_env("SENTINEL_EGRESS_ALLOWLIST", "") or "").split(",") if h.strip()],
    )

    return Settings(
        models=models,
        fusion=fusion,
        pipeline=pipeline,
        enforcement=enforcement,
        observability=observability,
        ingest=ingest,
        egress=egress,
    )


# ─────────────────────────────────────────────────────────────────────
# Singleton access
# ─────────────────────────────────────────────────────────────────────

_settings: Settings | None = None


def get_settings() -> Settings:
    """
    Returns the global Settings singleton.
    Loads configuration on first access.
    """
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def reload_settings() -> Settings:
    """Force-reload settings (e.g. after config file changes)."""
    global _settings
    _settings = load_settings()
    return _settings
