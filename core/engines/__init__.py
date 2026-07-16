# Sentinel — Security Engines
#
# Import engines directly from their submodules to avoid loading heavy
# ML dependencies (mlflow, sentence-transformers) unless explicitly needed.
#
# Examples:
#   from engines.fusion_engine import FusionEngine       # no ML deps
#   from engines.policy_engine import PolicyEngine       # no ML deps
#   from engines.access_engine import AccessEngine       # requires mlflow
#   from engines.ai_risk_engine import AIRiskEngine      # requires sentence-transformers
#   from pipeline.processor import SecurityPipeline      # requires all engines
