"""Report runtime package versions (Sentinel, MLflow, ML stack) at startup."""

import logging
from importlib import metadata

logger = logging.getLogger("sentinel.versions")

DEFAULT_PACKAGES = ["sentinel", "mlflow", "scikit-learn", "numpy", "pandas"]


def get_version_report(packages: list[str] | None = None) -> dict[str, str]:
    """Return {package: version}, or 'not installed' for missing packages."""
    report: dict[str, str] = {}
    for name in packages or DEFAULT_PACKAGES:
        try:
            report[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            report[name] = "not installed"
    return report


def log_versions() -> dict[str, str]:
    """Log the version report at INFO level and return it."""
    report = get_version_report()
    line = " ".join(f"{name}={version}" for name, version in report.items())
    logger.info("Runtime versions: %s", line)
    return report
