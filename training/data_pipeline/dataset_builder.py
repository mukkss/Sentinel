import pandas as pd
import numpy as np
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

RAW_FILE = Path("data") / "runtime_raw_events.csv"
OUTPUT_FILE = Path("data") / "access_training_dataset.csv"

WINDOW_SIZE = 1          # seconds
ANOMALY_RATE = 0.05      

print("Loading raw telemetry...")

df = pd.read_csv(RAW_FILE)


df["timestamp"] = pd.to_datetime(df["timestamp"])
df["timestamp"] = df["timestamp"].astype("int64") // 10**9

# assign time windows
df["window"] = (df["timestamp"] // WINDOW_SIZE).astype(int)

rows = []

print("Building feature windows...")

for window_id, group in df.groupby("window"):

    read_bytes = group[group["event_type"] == "READ"]["bytes"].sum()
    send_bytes = group[group["event_type"] == "SEND"]["bytes"].sum()

    total_bytes = group["bytes"].sum()

    process_count = group["process"].nunique()
    event_count = len(group)

    hour = pd.Timestamp.now().hour

    row = {
        "ebpf_read_bytes": read_bytes,
        "ebpf_send_bytes": send_bytes,
        "ebpf_total_bytes": total_bytes,
        "process_count": process_count,
        "event_count": event_count,
        "hour": hour,
        "after_hours": int(hour < 6 or hour > 20),
        "outbound_ratio": send_bytes / (read_bytes + 1),
        "read_then_send": int(read_bytes > 0 and send_bytes > 0),
        "is_anomaly": 0
    }

    rows.append(row)

dataset = pd.DataFrame(rows)

print("Initial windows:", len(dataset))

# STEP 1 — filter idle windows
dataset = dataset[
    (dataset["ebpf_read_bytes"] > 0) |
    (dataset["ebpf_send_bytes"] > 0)
]

print("After filtering idle windows:", len(dataset))

# STEP 2 — inject synthetic anomalies

num_anomalies = int(len(dataset) * ANOMALY_RATE)

print("Injecting anomalies:", num_anomalies)

anomaly_indices = np.random.choice(dataset.index, num_anomalies, replace=False)

for idx in anomaly_indices:

    dataset.loc[idx, "ebpf_read_bytes"] = np.random.randint(1_000_000, 3_000_000)
    dataset.loc[idx, "ebpf_send_bytes"] = np.random.randint(800_000, 2_500_000)

    dataset.loc[idx, "outbound_ratio"] = np.random.uniform(0.8, 1.0)

    dataset.loc[idx, "hour"] = np.random.choice([1, 2, 3])
    dataset.loc[idx, "after_hours"] = 1

    dataset.loc[idx, "read_then_send"] = 1

    dataset.loc[idx, "is_anomaly"] = 1

# STEP 3 — verify anomaly ratio

total_rows = len(dataset)
total_anomalies = dataset["is_anomaly"].sum()

print("\nDataset summary")
print("----------------------")
print("Total rows:", total_rows)
print("Anomalies:", total_anomalies)
print("Anomaly ratio:", round(total_anomalies / total_rows, 4))

dataset.to_csv(OUTPUT_FILE, index=False)

print("\nDataset saved to:", OUTPUT_FILE)