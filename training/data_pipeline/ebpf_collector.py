import subprocess
import re
import csv
from datetime import datetime
from pathlib import Path

OUTPUT = Path("data") / "runtime_raw_events.csv"

pattern = re.compile(r"(READ|SEND|WRITE) process=(\S+) pid=(\d+) bytes=(\d+)")

proc = subprocess.Popen(
    ["sudo", "bpftrace", "ebpf/data_flow.bt"],
    stdout=subprocess.PIPE,
    text=True
)

# Check if file already exists
file_exists = OUTPUT.exists()

with open(OUTPUT, "a", newline="") as f:

    writer = csv.writer(f)

    # Write header only if file is new or empty
    if not file_exists or OUTPUT.stat().st_size == 0:
        writer.writerow([
            "timestamp",
            "process",
            "pid",
            "event_type",
            "bytes"
        ])

    for line in proc.stdout:

        match = pattern.search(line)

        if not match:
            continue

        event_type, process, pid, bytes_val = match.groups()

        writer.writerow([
            datetime.utcnow().isoformat(),
            process,
            pid,
            event_type,
            int(bytes_val)
        ])

        print("logged:", process, event_type, bytes_val)