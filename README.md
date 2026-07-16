# Sentinel — Runtime LLM Security Platform

Sentinel is a Kubernetes-native, highly scalable runtime security platform designed specifically to secure AI Agents and LLM workloads. It correlates OS-level syscall telemetry via **eBPF** with application-level semantic analysis to detect data exfiltration, prompt injection, and compromised AI agents in real time.

## 🌟 Key Capabilities

- **Dual-Source Correlation**: Merges kernel telemetry (`sys_exit_read`, `sys_exit_write`) with AI application telemetry (prompts, retrieved chunks) via a sliding time-window correlator.
- **Multi-Signal AI Risk Engine**: Evaluates prompt similarity, contextual sensitivity, output risk, behavioral patterns, and keyword matches to generate a comprehensive risk score.
- **eBPF Anomaly Detection**: Wraps an Isolation Forest machine learning model to detect highly anomalous exfiltration access patterns dynamically.
- **Declarative Policy Engine**: YAML-driven policy rules allowing security teams to enforce `ALLOW`, `REVIEW`, or `BLOCK` actions without code changes.
- **Automated Kubernetes Enforcement**: Proactively intercepts compromised workloads by terminating processes (`SIGKILL`) or isolating Kubernetes Pods (`NetworkPolicy`).

## 📁 Repository Structure

```text
sentinel-workspace/
├── core/                         # The main Python processing pipeline (Worker)
│   ├── config/                   # Global configuration and rules
│   ├── engines/                  # Inference engines (AI Risk, Access, Policy, Fusion)
│   ├── ingestion/                # Telemetry receiver and eBPF Correlator
│   ├── models/                   # Pydantic schemas (SecurityEvent, Verdict)
│   └── pipeline/                 # The main asynchronous pipeline runner
├── observability/
│   └── ebpf/collector/native/    # High-performance C++ libbpf kernel tracer
├── sdk/python/                   # Python SDK for integrating AI applications
├── deployment/                   # Docker and Kubernetes deployment manifests
└── tests/                        # Unit and integration test suites
```

## 🚀 Quick Start (Local Development)

The easiest way to run Sentinel locally is using Docker Compose, which spins up the MLflow registry, Prometheus metrics, and the Sentinel pipeline:

```bash
# Start the full Sentinel stack
sudo docker compose build --no-cache
sudo docker compose up -d

# Verify services are healthy
sudo docker compose ps
```

## 📖 Documentation

* [User Guide](docs/user_guide.md): Learn how to instrument your AI agents and define security policies.
* [Architecture Philosophy](docs/architecture.md): Deep dive into the component design and decoupling strategy.
* [eBPF Native Telemetry](docs/native_telemetry_pipeline.md): Details on the high-performance C++ Ring Buffer collector.

## 🛠️ Testing

The project is fully tested via a robust Pytest suite:

```bash
# Make sure dev dependencies are installed
uv sync --all-packages

# Run Unit Tests
uv run pytest tests/unit/ -v

# Run Integration Validations
cd tests/integration
python validate_engine_initialization.py
```
