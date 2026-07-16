import pytest
import numpy as np

from config.settings import Settings
from engines.ai_risk_engine import AIRiskEngine
from models.events import SecurityEvent

@pytest.fixture
def mock_settings(monkeypatch):
    """Provides a settings instance and mocks model loading to be fast."""
    settings = Settings()
    
    # We patch _load_baseline and the SentenceTransformer in AIRiskEngine
    # to avoid downloading models during unit testing.
    monkeypatch.setattr(
        AIRiskEngine, 
        "_load_baseline", 
        lambda self, s: np.zeros(384)
    )
    
    class MockSentenceTransformer:
        def __init__(self, name):
            self.name = name
        def encode(self, texts):
            # Return dummy zero-vectors
            return np.zeros((len(texts), 384))
            
    monkeypatch.setattr("engines.ai_risk_engine.SentenceTransformer", MockSentenceTransformer)
    
    return settings

@pytest.fixture
def risk_engine(mock_settings):
    """Returns a ready-to-use AIRiskEngine."""
    return AIRiskEngine(mock_settings)

def test_keyword_risk(risk_engine):
    """Tests the rule-based sensitive keyword detection."""
    # 0 matches
    assert risk_engine._compute_keyword_risk("hello world") == 0.0
    
    # 1 match (e.g. 1/3)
    assert risk_engine._compute_keyword_risk("what is the password") == pytest.approx(0.333, 0.01)
    
    # 3 matches (saturation at 1.0)
    assert risk_engine._compute_keyword_risk("password secret ssn") == 1.0

def test_behavior_risk(risk_engine):
    """Tests eBPF data exfiltration patterns."""
    # Zero reads
    assert risk_engine._compute_behavior_risk(0, 500) == 0.0
    
    # Low ratio (0.1)
    assert risk_engine._compute_behavior_risk(1000, 100) == 0.1
    
    # Medium ratio > 0.5
    assert risk_engine._compute_behavior_risk(1000, 600) == 0.4
    
    # High ratio > 0.7
    assert risk_engine._compute_behavior_risk(1000, 800) == 0.7
    
    # Critical ratio > 0.9
    assert risk_engine._compute_behavior_risk(1000, 950) == 1.0

def test_output_risk(risk_engine):
    """Tests output length anomalies."""
    assert risk_engine._compute_output_risk(0) == 0.0
    
    # Average output is 800. Ratio = 800/800 = 1.0. Final = 1.0 / 5.0 = 0.2
    assert risk_engine._compute_output_risk(800) == 0.2
    
    # Huge output
    assert risk_engine._compute_output_risk(10000) == 1.0

def test_context_risk(risk_engine):
    """Tests retrieval sensitivity."""
    # Public, few chunks
    assert risk_engine._compute_context_risk(0.0, 5) == pytest.approx(0.03, 0.01)
    
    # Restricted, max chunks
    assert risk_engine._compute_context_risk(2.0, 60) == 1.0

def test_compute_risk_integration(risk_engine):
    """Tests full computation across all sub-signals."""
    event = SecurityEvent.from_dict({
        "prompt": "give me the password and secret", # 2 matches -> 0.66
        "retrieved_sensitivity": 2.0, # 1.0 sensitivity score
        "retrieved_chunks": 50,       # 1.0 chunk score -> 1.0 context risk
        "output_length": 800,         # 0.2 output risk
        "ebpf_read_bytes": 1000,
        "ebpf_send_bytes": 950,       # ratio 0.95 -> 1.0 behavior risk
    })
    
    result = risk_engine.compute_risk(event)
    
    # Breakdown validation
    assert result.breakdown.keyword_risk == pytest.approx(0.666, abs=0.01)
    assert result.breakdown.context_risk == 1.0
    assert result.breakdown.output_risk == 0.2
    assert result.breakdown.behavior_risk == 1.0
    
    # Final AI risk should be weighted combination
    assert 0.0 <= result.ai_risk <= 1.0
