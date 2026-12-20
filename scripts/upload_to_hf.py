"""
Sentinel — Upload Exported Models to Hugging Face Hub

Uploads the exported model artifacts from exported_models/ to a
Hugging Face repository for production distribution.

Prerequisites:
    pip install huggingface_hub
    huggingface-cli login   (or set HF_TOKEN env var)

Usage:
    python scripts/upload_to_hf.py
    python scripts/upload_to_hf.py --repo mukkss/sentinel-models --revision v0.1.0
"""

import argparse
import json
import sys
from pathlib import Path

try:
    from huggingface_hub import HfApi, create_repo
except ImportError:
    print("ERROR: huggingface_hub not installed. Run: pip install huggingface_hub")
    sys.exit(1)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPORT_DIR = PROJECT_ROOT / "exported_models"

DEFAULT_REPO = "mukkss/sentinel-models"


def main():
    parser = argparse.ArgumentParser(description="Upload Sentinel models to Hugging Face Hub")
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"HF repo name (default: {DEFAULT_REPO})")
    parser.add_argument("--revision", default="main", help="Branch or tag to upload to (default: main)")
    parser.add_argument("--private", action="store_true", help="Create repo as private")
    args = parser.parse_args()

    print("═" * 60)
    print("  Sentinel — Hugging Face Model Upload")
    print("═" * 60)
    print()

    if not EXPORT_DIR.exists():
        print(f"✗ Export directory not found: {EXPORT_DIR}")
        print("  Run 'python scripts/export_models.py' first.")
        sys.exit(1)

    # Verify model_card.json exists
    card_path = EXPORT_DIR / "model_card.json"
    if not card_path.exists():
        print("✗ model_card.json not found in exported_models/")
        sys.exit(1)

    card = json.loads(card_path.read_text())
    files_to_upload = []
    for model_info in card["models"].values():
        if model_info["exported"]:
            fpath = EXPORT_DIR / model_info["filename"]
            if fpath.exists():
                files_to_upload.append(fpath)

    # Always upload the model card
    files_to_upload.append(card_path)

    if not files_to_upload:
        print("✗ No model files found to upload.")
        sys.exit(1)

    print(f"Repository:  {args.repo}")
    print(f"Revision:    {args.revision}")
    print(f"Files:       {len(files_to_upload)}")
    for f in files_to_upload:
        print(f"  - {f.name} ({f.stat().st_size:,} bytes)")
    print()

    api = HfApi()

    # Create repo if it doesn't exist
    try:
        create_repo(args.repo, repo_type="model", private=args.private, exist_ok=True)
        print(f"✓ Repository '{args.repo}' ready")
    except Exception as e:
        print(f"⚠ Could not create/verify repo: {e}")

    # Upload files
    for fpath in files_to_upload:
        try:
            api.upload_file(
                path_or_fileobj=str(fpath),
                path_in_repo=fpath.name,
                repo_id=args.repo,
                repo_type="model",
                revision=args.revision,
            )
            print(f"✓ Uploaded: {fpath.name}")
        except Exception as e:
            print(f"✗ Failed to upload {fpath.name}: {e}")

    print()
    print(f"✓ Upload complete! Models available at: https://huggingface.co/{args.repo}")
    print()


if __name__ == "__main__":
    main()
