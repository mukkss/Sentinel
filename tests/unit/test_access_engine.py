import pytest
import pandas as pd
import numpy as np

from config.settings import Settings
from engines.access_engine import AccessEngine
from models.events import SecurityEvent

@pytest.fixture
def mock_settings(monkeypatch):
    """Mocks model loading."""
    settings = Settings()
    
    class MockIsolationForest:
        def decision_function(self, df: pd.DataFrame):
            # Return dummy scores based on read_then_send and outbound_ratio
            outbound_ratio = df["outbound_ratio"].iloc[0]
            read_then_send = df["read_then_send"].iloc[0]
            
            # Anomalous = low score (< 0), Normal = high score (> 0)
            if read_then_send and outbound_ratio > 0.8:
                return np.array([-0.4]) # Highly anomalous
            elif outbound_ratio < 0.1:
                return np.array([0.4])  # Highly normal
            else:
                return np.array([0.0])  # Neutral
                
    monkeypatch.setattr(
        AccessEngine, 
        "_load_model", 
        lambda self, s: MockIsolationForest()
    )
    
    return settings

@pytest.fixture
def access_engine(mock_settings):
    return AccessEngine(mock_settings)

def test_extract_features(access_engine):
    """Tests that the DataFrame has the correct columns for MLflow."""
    event = SecurityEvent.from_dict({
        "ebpf_read_bytes": 1000,
        "ebpf_send_bytes": 200,
        "ebpf_total_bytes": 1200,
        "process_count": 2,
        "event_count": 5,
        "hour": 2,
        "after_hours": True,
        "outbound_ratio": 0.2,
        "read_then_send": False,
    })
    
    df = access_engine._extract_features(event)
    
    # Verify column existence and typing matching the original dataset
    assert len(df.columns) == 9
    assert df["after_hours"].iloc[0] == 1
    assert df["read_then_send"].iloc[0] == 0
    assert df["hour"].iloc[0] == 2
    assert df["ebpf_read_bytes"].iloc[0] == 1000

def test_compute_risk_normal(access_engine):
    """Tests access risk for a normal background process."""
    event = SecurityEvent.from_dict({
        "outbound_ratio": 0.05,
        "read_then_send": False,
    })
    
    risk = access_engine.compute_risk(event)
    
    # -0.5 to +0.5 mapping. score=0.4 -> normalized = 1.0 - (0.4 - (-0.5)) / 1.0 = 1.0 - 0.9 = 0.1
    assert risk == pytest.approx(0.1, 0.01)

def test_compute_risk_anomalous(access_engine):
    """Tests access risk for a highly anomalous exfiltration pattern."""
    event = SecurityEvent.from_dict({
        "outbound_ratio": 0.95,
        "read_then_send": True,
    })
    
    risk = access_engine.compute_risk(event)
    
    # score=-0.4 -> normalized = 1.0 - (-0.4 - (-0.5)) / 1.0 = 1.0 - 0.1 = 0.9
    assert risk == pytest.approx(0.9, 0.01)

def test_compute_risk_degraded(monkeypatch):
    """Tests graceful fallback when the model fails to load."""
    settings = Settings()
    
    # Force _load_model to fail and return None
    monkeypatch.setattr(AccessEngine, "_load_model", lambda self, s: None)
    
    engine = AccessEngine(settings)
    
    event = SecurityEvent.from_dict({"outbound_ratio": 0.95})
    assert engine.compute_risk(event) == 0.0
