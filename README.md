# Sentinel

Sentinel is a runtime security prototype for AI agents and LLM workloads. It joins kernel-level file and network syscall telemetry (eBPF) with application-level AI events reported by agents, scores each correlated event, and applies a YAML policy verdict (ALLOW, REVIEW or BLOCK).

**Status:** prototype / development project. Interfaces, rules and deployment manifests change without notice. Enforcement is dry-run by default. Do not rely on it as a production control.

## Overview

Each event is built from two inputs:

- **Access signal:** eBPF read/send byte counts and process/event counts per time window, scored by an Isolation Forest model (when a model is available).
- **AI signal:** the prompt, retrieved-context sensitivity, output size, behavior correlation and keyword matches reported by the agent.

These are combined by a weighted fusion score with a correlation bonus, then evaluated against policy rules. What is scored is anomalous access volume and patterns plus heuristic AI-side risk indicators. Prompt injection is not classified directly; prompt risk is a similarity measure against a baseline embedding.

## Current capabilities

Everything in this list is implemented on `main`, except process termination, which is noted under Enforcement and in the actions table below.

- **Telemetry ingestion:** `POST /events/ai` on port 9090 (`core/ingestion/telemetry_receiver.py`), plus `GET /health`. Optional bearer token via `SENTINEL_TELEMETRY_TOKEN`; when unset, the endpoint is unauthenticated.
- **eBPF ingestion:** `SENTINEL_EBPF_SOURCE` selects `file` (CSV replay, default), `subprocess` (runs `bpftrace`) or `binary_socket` (Unix socket, `SENTINEL_EBPF_SOCKET_PATH`). See `core/ingestion/ebpf_reader.py`.
- **Correlation:** `core/ingestion/correlator.py` matches eBPF windows with AI events inside a sliding time window (`SENTINEL_CORRELATION_WINDOW`).
- **Access scoring:** `core/engines/access_engine.py` loads an MLflow sklearn model from a registry URI or a local directory. Without a model it degrades to risk 0.0.
- **AI risk scoring:** `core/engines/ai_risk_engine.py` combines prompt similarity (sentence-transformer embedding against a baseline), context sensitivity, output size, behavior and keyword heuristics.
- **Fusion:** `core/engines/fusion_engine.py`, weights and thresholds in `core/config/fusion_config.yaml`.
- **Policy engine:** rules in `core/config/rules.yaml` (`rules:` list with `priority`, `condition`, `action`) and a `default_action`. Actions are ALLOW, REVIEW and BLOCK.
- **Enforcement:** `core/engines/enforcement_engine.py`. Dry-run is on by default (`SENTINEL_ENFORCEMENT_DRY_RUN=true`). Process termination (SIGTERM) is reachable only when all of these hold: live mode (`SENTINEL_ENFORCEMENT_DRY_RUN=false`), the verdict is BLOCK, the target PID is not in `SENTINEL_PROTECTED_PIDS` (default `1`), `SENTINEL_ALLOW_DESTRUCTIVE` is `true` (default `true`), and the PID is known from an eBPF window (the top process of the window). PIDs come from the eBPF window only, so AI-only events cannot kill anything. Protected namespaces and PIDs are configurable. See the table below for what each action really does.
- **Model integrity:** SHA-256 check before loading a model file (`SENTINEL_MODEL_SHA256`). A mismatch raises and the model is not loaded. If no checksum is configured for a model, it loads with a warning.
- **Egress monitoring (watch-only):** `core/engines/egress_monitor.py`. Destinations reported by the SDK are compared with `SENTINEL_EGRESS_ALLOWLIST`; unapproved ones are logged and counted. Nothing is blocked. Idle when the allowlist is empty.
- **Prometheus metrics:** port 8000 (`core/metrics/prometheus.py`), see the metrics list below.
- **Python SDK:** `sdk/python/sentinel_sdk/client.py`. Provides `SentinelInstrumentation` (alias `TelemetryClient`), `track_event`, `report_event` (with `destinations`) and a `monitor` decorator.
- **Kubernetes:** Helm chart at `deployment/helm/sentinel` (worker Deployment and eBPF collector DaemonSet with `privileged` and `hostPID`, defined in `templates/deployment.yaml`). Raw manifests in `deployment/k8s/`.
- **Docker Compose:** `docker-compose.yml` at the repo root (worker, Prometheus, Grafana; no eBPF collector).
- **Grafana:** dashboard JSON at `observability/grafana/dashboards/sentinel_overview.json`.

### Enforcement actions

| Verdict | Handlers | Actual behavior on `main` |
|---|---|---|
| ALLOW | passthrough | None |
| REVIEW | audit log, SIEM alert record (MEDIUM and HIGH only) | Logs a warning. Records an alert action; no external SIEM is contacted. |
| BLOCK | block response, kill process, isolate pod, block alert | Block response only sets a reason string (no proxy). Kill (SIGTERM) runs only in live mode, for an unprotected PID taken from the top process of the eBPF window, and only when `SENTINEL_ALLOW_DESTRUCTIVE` is `true` (default `true`). AI-only events carry no PID, so they kill nothing. Pod isolation is a **stub**: it records the action, applies no NetworkPolicy. The alert is a critical log line; no external SIEM is contacted. |

### Prometheus metrics

`sentinel_events_total`, `sentinel_policy_decisions`, `sentinel_blocked_events_total`, `sentinel_exfiltration_detected_total` (incremented when `block_exfiltration_behavior` fires), `sentinel_egress_unapproved_total`, `sentinel_final_risk`, `sentinel_access_risk`, `sentinel_ai_risk`, `sentinel_processing_latency_seconds`.

## Quick start

Local stack with Docker Compose (worker on 9090/8000, Prometheus on 9091, Grafana on 3000 with admin/admin):

```bash
docker compose build
docker compose up -d
docker compose ps
curl -s http://localhost:9090/health
```

The worker runs in `file` replay mode and reads the CSV at `SENTINEL_EBPF_FILE_PATH` (`/app/data/runtime_raw_events.csv` inside the container). That file is not in the repository; mount one or change the source.

Kubernetes with Helm (images `sentinel-core` and `sentinel-ebpf-collector` must be built from `deployment/docker/` and be pullable by the cluster):

```bash
helm lint deployment/helm/sentinel
helm install sentinel deployment/helm/sentinel \
  --namespace sentinel-system --create-namespace
```

Raw manifests (namespace, RBAC, worker, eBPF DaemonSet, monitoring) are under `deployment/k8s/`. They are not exercised by the test suite.

## Configuration

All environment variables, defaults and their meaning are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md). Fusion weights and policy rules are in `core/config/fusion_config.yaml` and `core/config/rules.yaml`.

## Testing

Unit tests (177 passing on `main` at the time of writing):

```bash
uv sync --all-packages
uv run --offline --project core --group dev pytest tests/unit -q
```

Integration tests:

- `tests/integration/validate_*.py` are standalone scripts, not pytest tests. Run them with Python, for example `uv run --offline --project core python tests/integration/validate_engine_initialization.py`.
- `tests/integration/test_correlator_stress.py` is collected by pytest (`pytest tests/integration/test_correlator_stress.py`), but it currently fails with a stale `EBPFRawEvent` constructor argument (`comm`). Treat it as known broken until fixed.

## Documentation

- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): environment variable reference.
- [docs/user_guide.md](docs/user_guide.md): instrumenting agents and defining policies.
- [docs/architecture.md](docs/architecture.md): component design.
- [docs/HOW_SENTINEL_WORKS_END_TO_END.md](docs/HOW_SENTINEL_WORKS_END_TO_END.md): request-to-verdict walkthrough.
- [docs/AUTOMATION_AND_SDK_GUIDE.md](docs/AUTOMATION_AND_SDK_GUIDE.md): SDK install and Docker/Helm deployment.
- [docs/MODEL_LIFECYCLE.md](docs/MODEL_LIFECYCLE.md): model training, registry and integrity.
- [docs/ENTERPRISE_ADOPTION_GUIDE.md](docs/ENTERPRISE_ADOPTION_GUIDE.md): adoption considerations.
- [docs/native_telemetry_pipeline.md](docs/native_telemetry_pipeline.md): design notes for the native libbpf collector. The collector itself is not on `main` (see Planned).
- [mlops/README.md](mlops/README.md): MLflow tracking server setup.

## Planned / not yet built

- **Pod isolation via NetworkPolicy:** the isolate-pod handler is a stub. Planned.
- **Kernel-level connection tracing for egress:** egress checks use only destinations the SDK reports. Planned.
- **SIEM exporters:** no exporter exists; alerts are log lines and metric/record entries. Planned.
- **Automatic Hugging Face model download:** the Helm chart sets `HF_REPO`, `HF_REVISION` and `models.provider`, but no downloader code exists on `main`. Planned.
- **Policy reload:** rules are read at startup; `PolicyEngine.reload()` exists but nothing triggers it. Planned: a reload trigger.
- **Native libbpf collector:** lives on branch `feature/libbpf-migration`, not merged. `main` uses the `bpftrace`-based prototype in `observability/ebpf/collector/prototype/`.

## Repository layout

```text
core/                 Worker pipeline (ingestion, engines, policy, enforcement, metrics, config)
sdk/python/           Python SDK (sentinel_sdk)
observability/        eBPF prototype collector and Grafana dashboard
deployment/           Dockerfiles, Helm chart, raw Kubernetes manifests
mlops/                MLflow server setup
docs/                 Guides and reference
tests/                unit/ and integration/ suites
```

## License

See [LICENSE](LICENSE).
