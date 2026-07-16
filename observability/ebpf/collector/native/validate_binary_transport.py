#!/usr/bin/env python3
"""
Sentinel — Binary Transport Validation

This standalone script listens on the Sentinel Unix Domain Socket
and unpacks the packed binary C-structs emitted by the C++ eBPF Loader.

It validates the Native Loader independently of the ML pipeline.
"""

import socket
import struct
import os
import sys

SOCKET_PATH = "/var/run/sentinel/ebpf.sock"

# Struct format: 
# uint64_t timestamp_ns  (Q) -> 8 bytes
# uint32_t pid           (I) -> 4 bytes
# uint32_t bytes         (I) -> 4 bytes
# char comm[16]          (16s) -> 16 bytes
# uint8_t event_type     (B) -> 1 byte
# Total = 33 bytes. '<' ensures little-endian without implicit C-padding.
EVENT_STRUCT_FORMAT = "<QII16sB"
EVENT_STRUCT_SIZE = struct.calcsize(EVENT_STRUCT_FORMAT)

def main():
    print(f"Starting Independent Validation Server...")
    print(f"Expected Event ABI Size: {EVENT_STRUCT_SIZE} bytes (Must be exactly 33)")

    if EVENT_STRUCT_SIZE != 33:
        print("ERROR: Struct format size mismatch!")
        sys.exit(1)

    # Ensure socket directory exists
    os.makedirs(os.path.dirname(SOCKET_PATH), exist_ok=True)
    if os.path.exists(SOCKET_PATH):
        os.remove(SOCKET_PATH)

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(SOCKET_PATH)
        server.listen(1)
        print(f"Listening on {SOCKET_PATH}...")

        while True:
            conn, _ = server.accept()
            with conn:
                print("\n[+] C++ Loader Connected!")
                events_received = 0
                try:
                    while True:
                        data = conn.recv(EVENT_STRUCT_SIZE)
                        if not data:
                            break
                        if len(data) < EVENT_STRUCT_SIZE:
                            continue
                        
                        ts, pid, bytes_val, comm_raw, event_type = struct.unpack(EVENT_STRUCT_FORMAT, data)
                        comm = comm_raw.decode('utf-8').rstrip('\x00')
                        ev_type_str = ["READ", "WRITE", "SEND"][event_type] if event_type <= 2 else "UNKNOWN"
                        
                        print(f"  -> Event: {ev_type_str:<5} | PID: {pid:<6} | Comm: {comm:<12} | Bytes: {bytes_val}")
                        events_received += 1
                except ConnectionResetError:
                    pass
                print(f"[-] Loader Disconnected. Total events received: {events_received}")

if __name__ == "__main__":
    main()
