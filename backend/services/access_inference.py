import mlflow
import mlflow.sklearn
import pandas as pd

# -----  MLFLOW Server based model Loading  -----
# MLFLOW_TRACKING_URI = "http://localhost:5000"
# MODEL_URI = "models:/access-risk-model/Production"

# mlflow.set_tracking_uri(MLFLOW_TRACKING_URI)

# model = mlflow.sklearn.load_model(MODEL_URI)

# -----  Local model Loading  -----

MODEL_PATH = "../mlops/artifacts/1/models/m-a56910c8bad6494c86f2aee910a4fa5e/artifacts"

model = mlflow.sklearn.load_model(MODEL_PATH)

def compute_access_risk(event):

    features_df = pd.DataFrame([{
        "ebpf_read_bytes": event["ebpf_read_bytes"],
        "ebpf_send_bytes": event["ebpf_send_bytes"],
        "ebpf_total_bytes": event["ebpf_total_bytes"],
        "process_count": event["process_count"],
        "event_count": event["event_count"],
        "hour": event["hour"],
        "after_hours": event["after_hours"],
        "outbound_ratio": event["outbound_ratio"],
        "read_then_send": event["read_then_send"]
    }])

    score = model.decision_function(features_df)[0]

    normalized_risk = 1 - (score - (-0.5)) / (0.5 - (-0.5))
    normalized_risk = max(0, min(1, normalized_risk))

    return float(normalized_risk)

def main():
    sample_event = {
        "ebpf_read_bytes": 1000,
        "ebpf_send_bytes": 500,
        "ebpf_total_bytes": 1500,
        "process_count": 5,
        "event_count": 20,
        "hour": 22,
        "after_hours": 1,
        "outbound_ratio": 0.5,
        "read_then_send": 1
    }

    risk_score = compute_access_risk(sample_event)
    print(f"Predicted Access Risk Score: {risk_score:.4f}")

if __name__ == "__main__":
    main()