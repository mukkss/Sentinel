"""
Sentinel — Export Production Models from MLflow

Extracts the trained Isolation Forest model and LLM baseline vector
from the local MLflow artifacts directory into portable, standalone
joblib files suitable for uploading to Hugging Face Hub.

Usage:
    python scripts/export_models.py

Output:
    exported_models/
        access_model.joblib         # Isolation Forest sklearn model
        llm_baseline.joblib         # Sentence embedding baseline vector
        model_card.json             # Metadata (versions, training info)
"""

import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPORT_DIR = PROJECT_ROOT / "exported_models"

# MLflow artifact paths (adjust if experiment IDs differ)
MLFLOW_MODEL_DIR = PROJECT_ROOT / "mlops" / "artifacts"
LLM_BASELINE_PATH = PROJECT_ROOT / "training" / "notebooks" / "llm_baseline.pkl"


def find_mlflow_model_pkl() -> Path | None:
    """Walk the MLflow artifacts directory to find model.pkl."""
    if not MLFLOW_MODEL_DIR.exists():
        return None
    for pkl in MLFLOW_MODEL_DIR.rglob("model.pkl"):
        return pkl
    return None


def export_access_model(output_dir: Path) -> bool:
    """Export Isolation Forest model from MLflow format to standalone joblib."""
    pkl_path = find_mlflow_model_pkl()
    if pkl_path is None:
        print("⚠ MLflow model.pkl not found in mlops/artifacts/")
        print("  The access model will not be available in the export.")
        return False

    try:
        import mlflow.sklearn
        # Load via MLflow's sklearn loader (handles the MLmodel metadata)
        model_dir = pkl_path.parent
        model = mlflow.sklearn.load_model(str(model_dir))

        output_path = output_dir / "access_model.joblib"
        joblib.dump(model, output_path)
        print(f"✓ Exported access model → {output_path} ({output_path.stat().st_size:,} bytes)")
        return True
    except Exception as e:
        # Fallback: try direct joblib load of the pkl
        print(f"  MLflow load failed ({e}), attempting direct pkl copy...")
        try:
            model = joblib.load(pkl_path)
            output_path = output_dir / "access_model.joblib"
            joblib.dump(model, output_path)
            print(f"✓ Exported access model (direct) → {output_path}")
            return True
        except Exception as e2:
            print(f"✗ Failed to export access model: {e2}")
            return False


def export_llm_baseline(output_dir: Path) -> bool:
    """Export LLM baseline embedding vector."""
    if not LLM_BASELINE_PATH.exists():
        print(f"⚠ LLM baseline not found at {LLM_BASELINE_PATH}")
        return False

    try:
        baseline = joblib.load(LLM_BASELINE_PATH)
        output_path = output_dir / "llm_baseline.joblib"
        joblib.dump(baseline, output_path)
        print(f"✓ Exported LLM baseline → {output_path} ({output_path.stat().st_size:,} bytes)")
        return True
    except Exception as e:
        print(f"✗ Failed to export LLM baseline: {e}")
        return False


def write_model_card(output_dir: Path, access_ok: bool, baseline_ok: bool) -> None:
    """Write metadata about the exported models."""
    card = {
        "project": "sentinel",
        "version": "0.1.0",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "models": {
            "access_model": {
                "filename": "access_model.joblib",
                "type": "sklearn.ensemble.IsolationForest",
                "description": "Anomaly detection model for eBPF access patterns",
                "exported": access_ok,
            },
            "llm_baseline": {
                "filename": "llm_baseline.joblib",
                "type": "numpy.ndarray",
                "description": "Sentence embedding centroid for normal prompt baseline",
                "exported": baseline_ok,
            },
        },
        "runtime_requirements": {
            "python": ">=3.10",
            "scikit-learn": "1.6.1",
            "joblib": ">=1.5",
        },
    }
    card_path = output_dir / "model_card.json"
    card_path.write_text(json.dumps(card, indent=2))
    print(f"✓ Model card written → {card_path}")


def main():
    print("═" * 60)
    print("  Sentinel — Model Export Tool")
    print("═" * 60)
    print()

    # Clean and create export directory
    if EXPORT_DIR.exists():
        shutil.rmtree(EXPORT_DIR)
    EXPORT_DIR.mkdir(parents=True)
    print(f"Export directory: {EXPORT_DIR}\n")

    access_ok = export_access_model(EXPORT_DIR)
    baseline_ok = export_llm_baseline(EXPORT_DIR)
    write_model_card(EXPORT_DIR, access_ok, baseline_ok)

    print()
    if access_ok and baseline_ok:
        print("✓ All models exported successfully!")
        print(f"  Next: run 'python scripts/upload_to_hf.py' to publish to Hugging Face.")
    else:
        print("⚠ Some models were not exported. Check warnings above.")
    print()


if __name__ == "__main__":
    main()
