"""
Sentinel — Access Engine

Wraps the Isolation Forest / One-Class SVM anomaly model.
Accepts a SecurityEvent, extracts the eBPF feature vector,
and returns a normalized access risk score in [0, 1].

Original logic from: services/access_inference.py
Changes: model path now from Settings (not hardcoded),
         input is SecurityEvent (not raw dict).
"""

from __future__ import annotations

import joblib
import mlflow.sklearn
import pandas as pd
from pathlib import Path

from config.settings import Settings
from models.events import SecurityEvent
from engines.base import BaseAccessEngine
from models.integrity import ModelIntegrityError, check_model_file

# Decision function score bounds used for normalization.
# Isolation Forest: negative = anomalous, positive = normal
# These bounds match the training distribution from RunTime_model.ipynb
_SCORE_MIN = -0.5
_SCORE_MAX = 0.5

# Local files with these suffixes are bare joblib/pickle files, not MLflow directories.
_JOBLIB_SUFFIXES = (".joblib", ".pkl")


class AccessEngine(BaseAccessEngine):
    """
    Computes access risk from eBPF telemetry using a trained anomaly model.

    The model is loaded once at construction and reused across all events.
    Supports both local artifact paths and MLflow model registry URIs.
    """

    def __init__(self, settings: Settings) -> None:
        self._model = self._load_model(settings)

    # ─────────────────────────────────────────────────────────────────
    # Model Loading
    # ─────────────────────────────────────────────────────────────────

    def _load_model(self, settings: Settings):
        """
        Load the anomaly detection model. Prefers the model registry URI
        when provided (for production/Kubernetes), falls back to local path.
        """
        import logging
        path = Path(settings.models.access_model_path)
        try:
            if settings.models.mlflow_tracking_uri:
                mlflow.set_tracking_uri(settings.models.mlflow_tracking_uri)

            if settings.models.access_model_registry_uri:
                return mlflow.sklearn.load_model(settings.models.access_model_registry_uri)

            if not path.exists():
                logging.warning(f"Access model not found at {path}. Running in degraded mode (risk=0.0).")
                return None

            # Integrity check must run before deserialization and must fail closed.
            check_model_file("access_model", path, settings.models.model_checksums)
            if path.is_file() and path.suffix in _JOBLIB_SUFFIXES:
                # Bare joblib file (e.g. downloaded from Hugging Face Hub).
                return joblib.load(path)
            return mlflow.sklearn.load_model(settings.models.access_model_path)
        except ModelIntegrityError:
            raise
        except Exception as e:
            logging.warning(f"Failed to load Access model: {e}. Running in degraded mode.")
            return None

    # ─────────────────────────────────────────────────────────────────
    # Inference
    # ─────────────────────────────────────────────────────────────────

    def compute_risk(self, event: SecurityEvent) -> float:
        """
        Compute access anomaly risk from the eBPF telemetry in a SecurityEvent.

        Returns a float in [0.0, 1.0]:
          0.0 = completely normal access pattern
          1.0 = highly anomalous (likely exfiltration or unusual runtime behavior)
        """
        if self._model is None:
            return 0.0

        features = self._extract_features(event)
        raw_score = self._model.decision_function(features)[0]

        # Normalize: Isolation Forest score range → [0, 1]
        # decision_function closer to -0.5 → anomalous → risk = 1.0
        # decision_function closer to +0.5 → normal   → risk = 0.0
        normalized = 1.0 - (raw_score - _SCORE_MIN) / (_SCORE_MAX - _SCORE_MIN)
        return float(max(0.0, min(1.0, normalized)))

    # ─────────────────────────────────────────────────────────────────
    # Feature Extraction
    # ─────────────────────────────────────────────────────────────────

    def _extract_features(self, event: SecurityEvent) -> pd.DataFrame:
        """
        Build the feature DataFrame expected by the trained model.
        Column order and names must match the training schema.
        """
        return pd.DataFrame([{
            "ebpf_read_bytes":  event.ebpf_read_bytes,
            "ebpf_send_bytes":  event.ebpf_send_bytes,
            "ebpf_total_bytes": event.ebpf_total_bytes,
            "process_count":    event.process_count,
            "event_count":      event.event_count,
            "hour":             event.hour,
            "after_hours":      int(event.after_hours),
            "outbound_ratio":   event.outbound_ratio,
            "read_then_send":   int(event.read_then_send),
        }])
