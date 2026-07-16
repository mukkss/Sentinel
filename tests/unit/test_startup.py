from config.settings import get_settings
from engines.access_engine import AccessEngine
from engines.ai_risk_engine import AIRiskEngine
from engines.policy_engine import PolicyEngine
from engines.fusion_engine import FusionEngine

def test_startup():
    print("Loading settings...")
    try:
        settings = get_settings()
        print(f"Settings loaded: {settings}")
    except Exception as e:
        print(f"FAILED to load settings: {e}")
        return

    print("\nLoading Access Engine (Isolation Forest)...")
    try:
        access_engine = AccessEngine(settings)
        print("Access Engine initialized successfully.")
    except Exception as e:
        print(f"FAILED to initialize Access Engine: {e}")

    print("\nLoading AI Risk Engine (Sentence Transformers)...")
    try:
        ai_risk_engine = AIRiskEngine(settings)
        print("AI Risk Engine initialized successfully.")
    except Exception as e:
        print(f"FAILED to initialize AI Risk Engine: {e}")

    print("\nLoading Policy Engine...")
    try:
        policy_engine = PolicyEngine(settings)
        print(f"Policy Engine initialized. Loaded {len(policy_engine._rules)} rules.")
    except Exception as e:
        print(f"FAILED to initialize Policy Engine: {e}")

    print("\nLoading Fusion Engine...")
    try:
        fusion_engine = FusionEngine(settings)
        print("Fusion Engine initialized successfully.")
    except Exception as e:
        print(f"FAILED to initialize Fusion Engine: {e}")

if __name__ == "__main__":
    test_startup()
