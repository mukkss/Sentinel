# Sentinel Model Lifecycle & Runtime Guide

This document describes how machine learning models in Sentinel are trained, tracked, loaded, and protected at runtime. It separates what is **implemented on `main`** from what is **planned** (marked explicitly). Planned items are not working in the repository today.

---

## Architecture Overview

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│                          TRAINING & EXPERIMENTATION                         │
│                                                                             │
│  ┌─────────────────────────┐      ┌─────────────────────────┐               │
│  │ Jupyter Notebooks       │ ────►│ MLflow Tracking Server  │               │
│  │ (training/notebooks/)   │      │ (mlops/, dev only)      │               │
│  └─────────────────────────┘      └────────────┬────────────┘               │
└────────────────────────────────────────────────┼────────────────────────────┘
                                                 │
                                                 │ Export to models/ (planned: export_models.py)
                                                 ▼
                                    ┌─────────────────────────┐
                                    │ models/                 │
                                    │ access_model/ (MLflow   │
                                    │   sklearn model)        │
                                    │ llm_baseline.pkl        │
                                    └────────────┬────────────┘
                                                 │
                                                 │ Hugging Face upload (planned)
                                                 ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                  HUGGING FACE MODEL REPOSITORY (planned)                    │
│                       mukkss/sentinel-models                                │
└────────────────────────────────────────────────┬────────────────────────────┘
                                                 │
                                                 │ Download at startup (MODEL_PROVIDER=huggingface)
                                                 ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                             PRODUCTION RUNTIME                              │
│                                                                             │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │ Sentinel Worker Container                                             │  │
│  │                                                                       │  │
│  │  1. Load access model (local dir or MLflow registry URI)              │  │
│  │  2. Load AI baseline (local .pkl or registry URI)                     │  │
│  │  3. Verify SHA-256 if SENTINEL_MODEL_SHA256 is set                    │  │
│  │  4. Load models into AccessEngine & AIRiskEngine                      │  │
│  │                                                                       │  │
│  │  (planned) model_downloader.py: fetch missing files from HF Hub       │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Development Phase (MLflow)

During research and development, models are trained and tracked with MLflow:

- **Access model**: A scikit-learn model for eBPF runtime anomaly detection, trained offline in a notebook that is not part of this repository. Parameters, metrics, and the sklearn model are logged to MLflow.
- **AI baseline**: A centroid vector (numpy) of semantically benign prompt embeddings, computed with the sentence-embedding model `all-MiniLM-L6-v2` (`SENTINEL_EMBED_MODEL`). It is loaded at runtime with `joblib` from `models/llm_baseline.pkl`.
- **MLflow tracking server**: Defined in `mlops/docker-compose.yml` (image `ghcr.io/mlflow/mlflow`, port 5000, SQLite backend at `mlops/mlflow.db`).

> **Key principle**: The MLflow tracking server runs **only in development/MLOps environments**. The worker does not depend on a running MLflow server when models are loaded from the local directory.

---

## 2. Export & Distribution Phase

### Implemented today

Models are not exported to a standalone format by a script in the repository. The worker loads them directly from either:

- a local directory (`models/access_model`, set by `SENTINEL_ACCESS_MODEL_PATH`), or
- an MLflow registry URI (`SENTINEL_ACCESS_REGISTRY_URI`).

Likewise, the AI baseline is loaded from `models/llm_baseline.pkl` (`SENTINEL_LLM_BASELINE_PATH`) or a registry URI (`SENTINEL_LLM_REGISTRY_URI`).

### Planned (not yet in repository)

> The steps below describe a planned pipeline. None of these scripts, directories, or files exist on `main`.

- **Export**: `scripts/export_models.py` would extract MLflow artifacts into `exported_models/` with a `model_card.json` (metadata and runtime requirements).
- **Upload**: `scripts/upload_to_hf.py` would publish those artifacts to the Hugging Face repository `mukkss/sentinel-models`.

---

## 3. Production Runtime Phase

### What happens today

When the worker starts:

1. **Access model**: `AccessEngine` loads the MLflow sklearn model with `mlflow.sklearn.load_model` from either `SENTINEL_ACCESS_REGISTRY_URI` or the local directory `models/access_model` (`SENTINEL_ACCESS_MODEL_PATH`). A local directory needs no MLflow server.
2. **AI baseline**: The centroid vector is loaded with `joblib` from `SENTINEL_LLM_BASELINE_PATH` or from `SENTINEL_LLM_REGISTRY_URI`.
3. **Integrity check (optional)**: If `SENTINEL_MODEL_SHA256` is set, each model's SHA-256 is compared with the configured value. The format is `name=hex,name2=hex` (names such as `access_model` and `llm_baseline`). A mismatch refuses to load the model (fail closed). A model with no configured checksum loads with a WARNING.
4. **Embedding model**: `AIRiskEngine` loads the sentence-embedding model named by `SENTINEL_EMBED_MODEL`.

### Implemented: Hugging Face download (`MODEL_PROVIDER=huggingface`)

When `MODEL_PROVIDER=huggingface`, `SecurityWorker` calls `ensure_models()` (`core/models/model_downloader.py`) before any engine loads. The default is `local`, which downloads nothing and does not need `huggingface_hub`.

- Each file (`access_model.joblib`, `llm_baseline.joblib`) is fetched with `hf_hub_download` from `HF_REPO` at `HF_REVISION` and placed in `MODEL_CACHE_DIR`.
- **Checksum rule:** every downloaded file is verified against its `SENTINEL_MODEL_SHA256` entry before it is moved to its final path. The download goes to a temporary `.part` name and reaches the final name only through `os.replace`, so a half-verified file is never left there.
- **Fail closed:**
  - A checksum mismatch deletes the downloaded file and raises `ModelIntegrityError`. Startup stops.
  - A file with no configured checksum is refused by default. The worker logs an error and raises `ModelIntegrityError`. Set `SENTINEL_MODEL_ALLOW_UNVERIFIED=true` to accept such files, which are then downloaded with a warning.
- **Cache:** a file already in `MODEL_CACHE_DIR` that passes verification is not downloaded again. A cached file that fails verification is deleted and downloaded again.
- `huggingface_hub` is an optional extra (`pip install 'sentinel[hf]'`), imported only when a download is needed.

Download failures (network errors, unknown repository) are not retried. They stop startup.

### Planned (not yet in repository)

- (planned) Retries with exponential backoff for failed downloads.
- (planned) Running the download in a Kubernetes init container. The Helm chart does not yet do this.

Note: with `MODEL_PROVIDER=huggingface`, the worker uses the downloaded paths automatically. The engines load the verified files in `MODEL_CACHE_DIR`, and `SENTINEL_ACCESS_MODEL_PATH` and `SENTINEL_LLM_BASELINE_PATH` are not needed. With `MODEL_PROVIDER=local`, the engines read `SENTINEL_ACCESS_MODEL_PATH` and `SENTINEL_LLM_BASELINE_PATH` as before.

---

## 4. Runtime Configuration

### Implemented today

| Environment Variable | Description |
| :--- | :--- |
| `SENTINEL_ACCESS_MODEL_PATH` | Local directory for the access model (default `models/access_model`). |
| `SENTINEL_ACCESS_REGISTRY_URI` | MLflow registry URI for the access model. |
| `SENTINEL_LLM_BASELINE_PATH` | Local path for the AI baseline (default `models/llm_baseline.pkl`). |
| `SENTINEL_LLM_REGISTRY_URI` | Registry URI for the AI baseline. |
| `SENTINEL_EMBED_MODEL` | Sentence-embedding model (default `all-MiniLM-L6-v2`). |
| `SENTINEL_MODEL_SHA256` | Optional expected SHA-256 values, `name=hex,name2=hex`. |

### Hugging Face download settings

Read by the worker. Used when `MODEL_PROVIDER=huggingface`.

| Environment Variable | Intended Value | Description |
| :--- | :--- | :--- |
| `MODEL_PROVIDER` | `local` (default) or `huggingface` | Model source. |
| `HF_REPO` | `mukkss/sentinel-models` | Hugging Face repository ID. |
| `HF_REVISION` | `main` | Repository branch or version tag. |
| `MODEL_CACHE_DIR` | `/app/models` | Local path for cached models. |
| `SENTINEL_MODEL_ALLOW_UNVERIFIED` | `false` | Accept files with no SHA-256 configured (warning logged). |

### Local Air-Gapped Deployments

With `MODEL_PROVIDER=local` (the default), the worker makes no network calls for models. Place the model files in `models/` (or set the `SENTINEL_*` paths) and run without network access.

---

## 5. Graceful Degradation & Resilience

Behaviour when models are missing, implemented today:

- **Missing access model**: `AccessEngine` returns `access_risk = 0.0`.
- **Missing AI baseline**: `AIRiskEngine` uses a zero-vector baseline. Keyword and context sensitivity heuristics still run.
- **Missing sentence-embedding model**: `AIRiskEngine` startup fails. There is no fallback.
- **Checksum mismatch**: The model is refused and not loaded (fail closed). With `MODEL_PROVIDER=huggingface`, a mismatched download is deleted and startup stops.
- **Worker health**: The worker continues evaluating rule-based security policies (`rules.yaml`) when model-based scoring is degraded.
