"""
Sentinel — Structured Logging Utilities

Provides helper functions to configure standard Python logging to output
structured JSON logs. This is essential for log ingestion in production
environments (such as ELK/EFK, Loki, or Datadog).
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone


class JSONFormatter(logging.Formatter):
    """Custom logging formatter that outputs logs as structured JSON."""

    def format(self, record: logging.LogRecord) -> str:
        # Build standard log payload
        log_payload = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        # Include details if exception occurred
        if record.exc_info:
            log_payload["exception"] = self.formatException(record.exc_info)

        # Include custom dynamic fields added via extra=...
        # Standard LogRecord attributes to ignore
        standard_attrs = {
            "args", "asctime", "created", "exc_info", "exc_text", "filename",
            "funcName", "levelname", "levelno", "lineno", "module", "msecs",
            "msg", "name", "pathname", "process", "processName", "relativeCreated",
            "stack_info", "thread", "threadName"
        }
        
        for key, value in record.__dict__.items():
            if key not in standard_attrs and not key.startswith("_"):
                log_payload[key] = value

        return json.dumps(log_payload)


def setup_logging(level: str = "INFO", log_format: str = "json") -> None:
    """Configure the root logger with clean stdout routing and chosen format."""
    root_logger = logging.getLogger()
    
    # Reset existing handlers to prevent duplicate logs
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    # Set logger level
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root_logger.setLevel(numeric_level)

    # Create stream handler to stdout
    handler = logging.StreamHandler(sys.stdout)
    
    if log_format.lower() == "json":
        handler.setFormatter(JSONFormatter())
    else:
        # Sleek, clean standard format for local development console
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)-7s [%(name)s] %(message)s", datefmt="%H:%M:%S")
        )

    root_logger.addHandler(handler)
