import joblib
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
MODEL_PATH = BASE_DIR / "models" / "access_model.pkl"
SCALER_PATH = BASE_DIR / "models" / "scaler.pkl"

model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)

FEATURE_COLUMNS = [
    "bytes_read",
    "network_bytes_out",
    "sensitivity",
    "hour",
    "after_hours",
    "outbound_ratio"
]

def compute_access_risk(event):

    features_df = pd.DataFrame([{
        "bytes_read": event["bytes_read"],
        "network_bytes_out": event["network_bytes_out"],
        "sensitivity": event["sensitivity"],
        "hour": event["hour"],
        "after_hours": event["after_hours"],
        "outbound_ratio": event["outbound_ratio"]
    }])

    scaled = scaler.transform(features_df)

    score = model.decision_function(scaled)[0]

    normalized_risk = 1 - (score - (-0.5)) / (0.5 - (-0.5))
    normalized_risk = max(0, min(1, normalized_risk))

    return float(normalized_risk)