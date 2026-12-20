# Configuration Reference

Sentinel settings are read once at startup from environment variables, layered over the hardcoded defaults in `core/config/settings.py` and the fusion weights in `core/config/fusion_config.yaml`. Values are not hot-reloaded: restart the worker after changing any of them.

Defaults below are copied from `core/config/settings.py`. Paths shown as `<PROJECT_ROOT>` are resolved at runtime from the repository location. A variable that is unset or set to an empty string falls back to its default.

Type notes: `bool` accepts `1`, `true` or `yes` (case-insensitive) as true; any other value is false.

## Ingestion

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_RECEIVER_HOST` | `0.0.0.0` | string (host) | Bind address for the AI event receiver. |
| `SENTINEL_RECEIVER_PORT` | `9090` | int | Port for the AI event receiver. |

## eBPF

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_EBPF_SOURCE` | `file` | string: `file`, `subprocess` or `binary_socket` | Telemetry source: `file` tails a CSV file (default); `subprocess` runs bpftrace directly (needs CAP_BPF); `binary_socket` reads binary records from a Unix socket. |
| `SENTINEL_EBPF_FILE_PATH` | `<PROJECT_ROOT>/data/runtime_raw_events.csv` | file path | CSV file tailed in `file` mode. |
| `SENTINEL_EBPF_SOCKET_PATH` | `/var/run/sentinel/ebpf.sock` | Unix socket path | Socket used in `binary_socket` mode. |
| `SENTINEL_EBPF_WINDOW_SIZE` | `1` | int (seconds) | eBPF telemetry window size. |

## Telemetry receiver / auth

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_TELEMETRY_TOKEN` | unset (`None`) | string, optional | Shared bearer token required on `POST /events/ai` (the telemetry ingestion endpoint); `GET /health` stays open. Empty or unset means auth is off and the receiver accepts unauthenticated requests. SDK clients must send the same token. |

## Models

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_ACCESS_MODEL_PATH` | `<PROJECT_ROOT>/models/access_model` | file path | Local path of the access anomaly model. |
| `SENTINEL_LLM_BASELINE_PATH` | `<PROJECT_ROOT>/models/llm_baseline.pkl` | file path | Local path of the LLM baseline model. |
| `SENTINEL_EMBED_MODEL` | `all-MiniLM-L6-v2` | string (Sentence Transformer name) | Sentence Transformer used for prompt embedding. |
| `MLFLOW_TRACKING_URI` | unset (`None`) | URI, optional | MLflow tracking server, used when loading from the model registry. |
| `SENTINEL_ACCESS_REGISTRY_URI` | unset (`None`) | URI, optional | Registry URI for the access model, e.g. `models:/access-risk-model/Production`. |
| `SENTINEL_LLM_REGISTRY_URI` | unset (`None`) | URI, optional | Registry URI for the LLM baseline, e.g. `models:/llm-baseline-model/Production`. |
| `SENTINEL_MODEL_SHA256` | empty (no checks) | `name=hex,name2=hex` | Expected SHA-256 per local model file, keyed by `access_model` and `llm_baseline`. Hex is lowercased. A malformed entry raises an error at startup. |
| `MODEL_PROVIDER` | `local` | `local` or `huggingface` | `huggingface` makes the worker download the model files from Hugging Face Hub into `MODEL_CACHE_DIR` at startup, verifying each against `SENTINEL_MODEL_SHA256`. `local` downloads nothing and does not need `huggingface_hub`. |
| `HF_REPO` | `mukkss/sentinel-models` | Hub repository ID | Repository the model files are downloaded from when `MODEL_PROVIDER=huggingface`. |
| `HF_REVISION` | `main` | branch, tag or commit | Revision of `HF_REPO` to download. |
| `MODEL_CACHE_DIR` | `<PROJECT_ROOT>/models` | directory path | Where downloaded, verified model files are placed. |
| `SENTINEL_MODEL_ALLOW_UNVERIFIED` | `false` | bool | When `true`, a model file with no `SENTINEL_MODEL_SHA256` entry is downloaded anyway, with a warning. When `false` (default), that download is refused and startup fails. Use only for development. |

## Enforcement (safety)

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_ENFORCEMENT_DRY_RUN` | `true` | bool | When true, enforcement is simulated only. Set to `false` to enable live enforcement. |
| `SENTINEL_ALLOW_DESTRUCTIVE` | `true` | bool | Whether destructive enforcement actions are permitted. |
| `SENTINEL_PROTECTED_NAMESPACES` | `kube-system,sentinel-system` | comma-separated list | Kubernetes namespaces that enforcement must never touch. |
| `SENTINEL_PROTECTED_PIDS` | `1` | comma-separated list of ints | Process IDs that enforcement must never touch. Non-numeric entries are ignored. |

## Fusion & risk

Weights and thresholds for the risk fusion engine. Defaults come from `fusion_config.yaml` when present, otherwise from the values shown.

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_FUSION_ACCESS_WEIGHT` | `0.4` | float | Weight of the access-anomaly score in the fused risk. |
| `SENTINEL_FUSION_AI_WEIGHT` | `0.4` | float | Weight of the AI (LLM) score in the fused risk. |
| `SENTINEL_FUSION_SENSITIVITY_WEIGHT` | `0.2` | float | Weight of the data-sensitivity score in the fused risk. |
| `SENTINEL_FUSION_CORRELATION_THRESHOLD` | `0.7` | float | Score both access and AI risk must exceed to trigger correlation escalation. |
| `SENTINEL_FUSION_CORRELATION_BONUS` | `0.15` | float | Bonus added to risk when correlation escalation triggers. |
| `SENTINEL_FUSION_LOW_THRESHOLD` | `0.4` | float | Upper bound of the low risk level. |
| `SENTINEL_FUSION_HIGH_THRESHOLD` | `0.7` | float | Lower bound of the high risk level. |

## Policy

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_POLICY_RULES_PATH` | `<PROJECT_ROOT>/core/config/rules.yaml` | file path | Policy rules file loaded by the pipeline. |

## Pipeline

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_CORRELATION_WINDOW` | `5` | int (seconds) | Time window for correlating events. |
| `SENTINEL_WORKER_BATCH_SIZE` | `32` | int | Number of events the worker processes per batch. |
| `SENTINEL_WORKER_POLL_INTERVAL` | `0.5` | float (seconds) | How often the worker polls for new events. |

## Observability / metrics

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_METRICS_ENABLED` | `true` | bool | Enables Prometheus metrics export. |
| `SENTINEL_METRICS_PORT` | `8000` | int | HTTP port for Prometheus metrics. |
| `SENTINEL_LOG_LEVEL` | `INFO` | string (log level) | Structured log level. |
| `SENTINEL_LOG_FORMAT` | `json` | string: `json` or `console` | Log output format. |

## Egress monitor

| Variable | Default | Type / format | Purpose |
|---|---|---|---|
| `SENTINEL_EGRESS_ALLOWLIST` | empty (monitor idle) | comma-separated hosts; `*.suffix` wildcards allowed | Approved outbound destination hosts. Empty means egress monitoring is idle and watch-only. |
