import pandas as pd
import numpy as np
import random
from datetime import datetime
from pathlib import Path



# CONFIG
NUM_EVENTS = 10000
ANOMALY_RATE = 0.06  # 6%
BASE_DIR = Path(__file__).resolve().parents[3]
OUTPUT_PATH = BASE_DIR / "data" / "runtime_output.csv"


# USER POOL
users = []

for i in range(40):
    users.append({"user_id": f"analyst_{i}", "role": "analyst"})

for i in range(5):
    users.append({"user_id": f"admin_{i}", "role": "admin"})

for i in range(5):
    users.append({"user_id": f"ai_agent_{i}", "role": "ai"})


# NORMAL BEHAVIOR FUNCTIONS 
def generate_normal_event(user):
    role = user["role"]
    
    if role == "analyst":
        bytes_read = np.random.randint(5000, 50000)
        sensitivity = np.random.choice([0, 1], p=[0.7, 0.3])
        destination = "internal"
        
    elif role == "admin":
        bytes_read = np.random.randint(10000, 100000)
        sensitivity = np.random.choice([0, 1, 2], p=[0.4, 0.4, 0.2])
        destination = "internal"
        
    else:  # ai agent
        bytes_read = np.random.randint(20000, 80000)
        sensitivity = np.random.choice([0, 1, 2], p=[0.5, 0.3, 0.2])
        destination = "ai"
    
    network_bytes_out = int(bytes_read * np.random.uniform(0.1, 0.4))
    hour = np.random.randint(9, 18)

    return {
        "bytes_read": bytes_read,
        "sensitivity": sensitivity,
        "network_bytes_out": network_bytes_out,
        "destination": destination,
        "hour": hour,
        "is_anomaly": 0
    }


# ANOMALY INJECTION
def inject_anomaly(event):
    event["bytes_read"] = np.random.randint(500000, 2000000)
    event["sensitivity"] = 2
    event["network_bytes_out"] = int(event["bytes_read"] * np.random.uniform(0.8, 1.0))
    event["destination"] = "external"
    event["hour"] = np.random.choice([1, 2, 3])
    event["is_anomaly"] = 1
    return event


# EVENT GENERATION
events = []

for event_id in range(NUM_EVENTS):
    user = random.choice(users)
    base_event = generate_normal_event(user)
    
    if random.random() < ANOMALY_RATE:
        base_event = inject_anomaly(base_event)
    
    event_record = {
        "event_id": event_id,
        "user_id": user["user_id"],
        "role": user["role"],
        "bytes_read": base_event["bytes_read"],
        "sensitivity": base_event["sensitivity"],
        "network_bytes_out": base_event["network_bytes_out"],
        "destination": base_event["destination"],
        "hour": base_event["hour"],
        "is_anomaly": base_event["is_anomaly"]
    }
    
    events.append(event_record)


# SAVE DATA
df = pd.DataFrame(events)
df.to_csv(OUTPUT_PATH, index=False)

print("Dataset generated successfully.")
print("Total events:", len(df))
print("Anomalies:", df["is_anomaly"].sum())