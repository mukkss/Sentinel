# Sentinel — Architecture Philosophy

---

## Design Principles

Sentinel follows a **layered runtime security architecture** where each component has a single responsibility. Runtime telemetry collection, AI semantic analysis, risk scoring, policy evaluation, enforcement, and observability remain independent modules connected through unified `SecurityEvent` and `SecurityVerdict` models.

This separation allows each layer to **evolve independently** while keeping the platform scalable, extensible, and maintainable.

---

## Core Tenets

### 1. Schema-Driven Pipeline

Every component in the pipeline operates on two typed schemas:

- **`SecurityEvent`** — the unified input (eBPF telemetry + AI metadata + K8s context)
- **`SecurityVerdict`** — the unified output (risk scores + policy action + enforcement result)

No component passes raw dicts. The schema is the contract.

### 2. Decision ≠ Execution

The **Policy Engine** decides what action *should* be taken (ALLOW / REVIEW / BLOCK). The **Enforcement Engine** executes that action (terminate process, isolate pod, sanitize response). This separation enables:

- Dry-run mode for policy validation without disruption
- Per-namespace enforcement overrides
- Independent scaling of detection vs. enforcement

### 3. Framework-Agnostic Telemetry

The Telemetry Instrumentation Layer does not assume a specific AI framework. It defines a transport-agnostic contract: any framework (LangChain, CrewAI, ADK, OpenAI wrappers, MCP) can emit standardized telemetry events. The collector is a pluggable adapter — HTTP today, Unix sockets or gRPC tomorrow.

### 4. Dual-Source Correlation

Security events are formed by correlating two independent data sources:

| Source | What It Sees | What It Misses |
|--------|-------------|----------------|
| **eBPF** (kernel) | System calls, byte flows, process behavior | Prompt content, model identity, document sensitivity |
| **AI Metadata** (agent) | Prompt text, model name, RAG chunks, output | Actual bytes transferred, network connections, file reads |

Neither source alone is sufficient for runtime AI security. Sentinel fuses both into a unified SecurityEvent before scoring.

### 5. Extensible by Contract

Every pipeline engine implements an abstract base class (see `engines/base.py`):

```
BaseAccessEngine      → compute_risk(event) → float
BaseAIRiskEngine      → compute_risk(event) → AIRiskResult
BaseFusionEngine      → compute(event, access, ai) → FusionResult
BasePolicyProvider    → evaluate(scores) → PolicyResult
BaseEnforcementProvider → enforce(verdict) → EnforcementResult
BaseTelemetryCollector  → get_event(timeout) → TelemetryEvent
```

Custom implementations (OPA policies, Falco detectors, webhook enforcers) can be dropped in without modifying the core pipeline.

### 6. Observable Security

A security platform that cannot observe itself is a liability. Every verdict produces:

- **Prometheus metrics** — counters, histograms, and latency tracking
- **Structured JSON logs** — machine-parseable audit trail
- **Grafana dashboards** — real-time security posture visualization

### 7. Kubernetes-Native by Design

The `SecurityEvent` schema carries full Kubernetes metadata: cluster, namespace, node, pod, container ID, image name, and service account. The enforcement engine interfaces with the Kubernetes API for pod isolation and NetworkPolicy enforcement. RBAC manifests grant least-privilege access for the worker service account.

---

## Pipeline Flow

```
┌──────────────┐    ┌──────────────────┐
│ Kernel eBPF  │    │ AI Application   │
│ (libbpf)     │    │ (SDK/Agent)      │
└──────┬───────┘    └────────┬─────────┘
       │                     │
┌──────▼───────┐             │
│ C++ Loader   │    ┌────────▼─────────┐
│ (Unix Sock)  │    │ Telemetry        │
└──────┬───────┘    │ Receiver (HTTP)  │
       │            └────────┬─────────┘
       └──────────┬──────────┘
                  │
         ┌────────▼────────┐
         │ Event Correlator │
         │ (multi-factor)   │
         └────────┬─────────┘
                  │
         ┌────────▼────────┐
         │ Access Engine    │ ← eBPF anomaly score
         ├─────────────────┤
         │ AI Risk Engine   │ ← 5-signal semantic risk
         ├─────────────────┤
         │ Fusion Engine    │ ← weighted correlation
         ├─────────────────┤
         │ Policy Engine    │ ← ALLOW / REVIEW / BLOCK
         ├─────────────────┤
         │ Enforcement      │ ← execute countermeasures
         └────────┬─────────┘
                  │
         ┌────────▼────────┐
         │ Observability    │
         │ (Prometheus +    │
         │  JSON Logs +     │
         │  Grafana)        │
         └─────────────────┘
```

---

## Worker Stage Architecture

The `SecurityWorker` processes events through four sequential stages, each designed to be independently extractable into its own Kubernetes Deployment:

| Stage | Responsibility | Extractable Worker |
|-------|---------------|-------------------|
| **Collection** | Poll eBPF + Telemetry Receiver | Collector Worker |
| **Correlation** | Join sources into SecurityEvents | Correlation Worker |
| **Inference** | Score + Policy + Enforcement | Inference Worker |
| **Dispatch** | Metrics, logging, handler callbacks | Dispatch Worker |

Currently all stages run in a single process with in-memory queues. For distributed deployments, the inter-stage communication can be replaced with Redis Streams, NATS, or gRPC without changing the stage implementations.
