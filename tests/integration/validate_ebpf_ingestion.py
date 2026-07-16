#!/usr/bin/env python3
"""
Phase 3 Validation Script
Run from the backend/ directory (with venv active):
    python3 validate_phase3.py

Tests:
  - Initializes the backend AIEventReceiver.
  - Simulates an AI Agent using the sentinel_sdk client.
  - Verifies non-blocking HTTP telemetry delivery.
"""

import sys
import time
from pathlib import Path

# Add core directory to sys.path
core_dir = str(Path(__file__).parent.parent.parent / "core")
sys.path.insert(0, core_dir)

# Add the SDK directory to sys.path so we can import it without installing it
sdk_path = str(Path(__file__).parent.parent / "sdk" / "python")
sys.path.insert(0, sdk_path)


def test_sdk_integration():
    from ingestion.ai_event_receiver import AIEventReceiver
    from config.settings import get_settings
    from sentinel_sdk import SentinelInstrumentation

    import dataclasses
    settings = get_settings()
    # Use a custom port to avoid conflict if the main worker is running
    settings.ingest = dataclasses.replace(settings.ingest, receiver_port=9099)
    
    receiver = AIEventReceiver(settings)
    receiver.start()
    
    print(f"  ✅ AIEventReceiver started on port {settings.ingest.receiver_port}")
    
    # Wait for the uvicorn server to fully boot
    time.sleep(1)
    
    try:
        # Initialize the SDK
        sentinel = SentinelInstrumentation(
            endpoint=f"http://127.0.0.1:{settings.ingest.receiver_port}",
            agent_name="test-sdk-agent",
            model_name="test-model"
        )
        print("  ✅ SentinelInstrumentation client initialized")
        
        # 1. Test manual reporting
        sentinel.report_event(
            prompt="Find confidential documents",
            retrieved_chunks=3,
            retrieved_sensitivity=1.5,
            output_length=500
        )
        
        # Wait a moment for the background thread to POST the data
        time.sleep(0.5)
        
        event1 = receiver.get_event(timeout=0.5)
        assert event1 is not None, "Failed to receive manual event"
        assert event1.agent_name == "test-sdk-agent"
        assert event1.prompt == "Find confidential documents"
        assert event1.retrieved_chunks == 3
        assert event1.retrieved_sensitivity == 1.5
        assert event1.output_length == 500
        print("  ✅ Manual report_event() delivered via HTTP successfully")
        
        # 2. Test decorator reporting
        @sentinel.monitor
        def dummy_agent(prompt: str):
            # simulate LLM latency
            time.sleep(0.1)
            return "This is a dummy response."
            
        result = dummy_agent(prompt="Hello Sentinel")
        assert result == "This is a dummy response."
        
        # Wait for the background thread
        time.sleep(0.5)
        
        event2 = receiver.get_event(timeout=0.5)
        assert event2 is not None, "Failed to receive decorated event"
        assert event2.prompt == "Hello Sentinel"
        assert event2.output_length == len(result)
        print("  ✅ @sentinel.monitor decorator delivered telemetry successfully")
        
    finally:
        # Clean up SDK and Receiver
        sentinel.shutdown()
        receiver.stop()
        print("  ✅ Cleanly shut down client and server")


if __name__ == "__main__":
    print("\n═══ Phase 3 Validation ═══\n")
    
    try:
        import requests
    except ImportError:
        print("⚠️  'requests' library not found. The SDK requires it.")
        print("   Install via: uv pip install requests")
        sys.exit(1)
        
    test_sdk_integration()

    print("\n═══════════════════════════════════════")
    print("  Phase 3 — All validations passed ✅")
    print("═══════════════════════════════════════\n")
