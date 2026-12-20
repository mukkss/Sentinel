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
                                                 │ Download at startup (planned)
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

### Planned (not yet in repository)

> Automatic download from Hugging Face is not implemented. `core/models/model_downloader.py` exists only in a local, uncommitted checkout and is not on `main`.

- Check `MODEL_CACHE_DIR` (`/app/models`) for missing model files.
- (planned) Fetch missing files with a Hub download call, with retries and exponential backoff.
- Cache downloaded files to a persistent volume, so restarts skip the download.
- Run the download in an init container.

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

### Planned (not yet in repository)

The Helm chart (`deployment/helm/sentinel/values.yaml`) sets the following on the worker. **The Python code does not read them yet**, so they have no effect today.

| Environment Variable | Intended Value | Description |
| :--- | :--- | :--- |
| `MODEL_PROVIDER` | `huggingface` or `local` | Model source. |
| `HF_REPO` | `mukkss/sentinel-models` | Hugging Face repository ID. |
| `HF_REVISION` | `main` | Repository branch or version tag. |
| `MODEL_CACHE_DIR` | `/app/models` | Local path for cached models. |

### Local Air-Gapped Deployments (planned)

Once `MODEL_PROVIDER` is read by the code, the intended air-gapped flow is to pre-populate `/app/models` through a volume or init container and set `MODEL_PROVIDER=local`. Today, air-gapped deployments can instead place the model files in `models/` (or set the `SENTINEL_*` paths) and run without network access.

---

## 5. Graceful Degradation & Resilience

Behaviour when models are missing, implemented today:

- **Missing access model**: `AccessEngine` returns `access_risk = 0.0`.
- **Missing AI baseline**: `AIRiskEngine` uses a zero-vector baseline. Keyword and context sensitivity heuristics still run.
- **Missing sentence-embedding model**: `AIRiskEngine` startup fails. There is no fallback.
- **Checksum mismatch**: The model is refused and not loaded (fail closed).
- **Worker health**: The worker continues evaluating rule-based security policies (`rules.yaml`) when model-based scoring is degraded.
