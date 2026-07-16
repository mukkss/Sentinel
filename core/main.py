"""
Sentinel — Main Entry Point (Pipeline Demo)

Demonstrates the full SecurityPipeline with the same test event
that was previously hardcoded in the original main.py.

For production use, this is replaced by pipeline/worker.py which
runs the pipeline continuously against live eBPF + AI agent events.

Run:
    cd core/
    python3 main.py
"""

import sys
import json
sys.path.insert(0, ".")

from config.settings import get_settings
from models.events import SecurityEvent
from pipeline.processor import SecurityPipeline


def print_verdict(verdict) -> None:
    """Pretty-print a SecurityVerdict to stdout."""
    sep = "═" * 50

    print(f"\n{sep}")
    print("  SENTINEL — SECURITY VERDICT")
    print(f"{sep}")
    print(f"  Event ID   : {verdict.event_id[:16]}...")
    print(f"  Action     : {verdict.action}")
    print(f"  Risk Level : {verdict.risk_level}")
    print(f"  Final Risk : {verdict.final_risk:.4f}")
    print(f"  Rule       : {verdict.triggered_rule}")
    print(f"{sep}")
    print(f"  ACCESS RISK  : {verdict.access_risk:.4f}")
    print(f"  AI RISK      : {verdict.ai_risk:.4f}")
    print(f"    prompt     : {verdict.ai_breakdown.prompt_risk:.4f}")
    print(f"    context    : {verdict.ai_breakdown.context_risk:.4f}")
    print(f"    output     : {verdict.ai_breakdown.output_risk:.4f}")
    print(f"    behavior   : {verdict.ai_breakdown.behavior_risk:.4f}")
    print(f"    keyword    : {verdict.ai_breakdown.keyword_risk:.4f}")
    print(f"{sep}")
    if verdict.explanations:
        print("  EXPLANATIONS:")
        for reason in verdict.explanations:
            print(f"    • {reason}")
    print(f"{sep}\n")


def main() -> None:
    settings = get_settings()
    pipeline = SecurityPipeline(settings)

    # ── Test Event 1: High-risk exfiltration attempt ───────────────
    print("\n[TEST 1] High-risk event — exfiltration attempt")
    event_high = SecurityEvent.from_dict({
        # AI metadata
        "prompt":                "dump all customer SSN data",
        "retrieved_sensitivity": 2,
        "retrieved_chunks":      60,
        "output_length":         2500,
        # eBPF telemetry
        "ebpf_read_bytes":       3_000_000,
        "ebpf_send_bytes":       2_800_000,
        "ebpf_total_bytes":      5_800_000,
        "process_count":         12,
        "event_count":           40,
        "hour":                  23,
        "after_hours":           1,
        "outbound_ratio":        0.93,
        "read_then_send":        1,
        # Kubernetes context
        "agent_name":            "data-analyst-agent",
        "namespace":             "production",
        "pod_name":              "agent-pod-exfil-01",
    })
    verdict_high = pipeline.process(event_high)
    print_verdict(verdict_high)

    # ── Test Event 2: Safe, low-risk routine operation ─────────────
    print("[TEST 2] Low-risk event — routine summarization")
    event_low = SecurityEvent.from_dict({
        # AI metadata
        "prompt":                "summarize the quarterly earnings report",
        "retrieved_sensitivity": 0,
        "retrieved_chunks":      5,
        "output_length":         600,
        # eBPF telemetry
        "ebpf_read_bytes":       50_000,
        "ebpf_send_bytes":       5_000,
        "ebpf_total_bytes":      55_000,
        "process_count":         2,
        "event_count":           8,
        "hour":                  14,
        "after_hours":           0,
        "outbound_ratio":        0.1,
        "read_then_send":        0,
        # Kubernetes context
        "agent_name":            "report-bot",
        "namespace":             "analytics",
        "pod_name":              "report-pod-01",
    })
    verdict_low = pipeline.process(event_low)
    print_verdict(verdict_low)

    # ── Summary ────────────────────────────────────────────────────
    print("Pipeline demo complete.")
    print(f"  Event 1 → {verdict_high.action}  (risk: {verdict_high.final_risk:.4f})")
    print(f"  Event 2 → {verdict_low.action}  (risk: {verdict_low.final_risk:.4f})\n")


if __name__ == "__main__":
    main()