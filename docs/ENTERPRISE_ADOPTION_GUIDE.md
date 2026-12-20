# Sentinel Integration & Deployment Guide: Production Enterprise Adoption

This document provides a comprehensive guide on how an organization or security engineering team can adopt, integrate, and operationalize **Sentinel** within their corporate infrastructure, enterprise Kubernetes clusters, and AI application stacks.

---

## 🏗️ 1. Deployment Architecture Overview

In an enterprise environment, Sentinel runs as two workloads: a **worker Deployment** that scores events, and an **eBPF collector DaemonSet** that runs on every node. There is no sidecar.

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                      Kubernetes Cluster / Production                    │
│                                                                         │
│  ┌─────────────────────────┐            ┌────────────────────────────┐  │
│  │   Node A                │            │   Node B                   │  │
│  │                         │            │                            │  │
│  │ ┌─────────────────────┐ │            │ ┌────────────────────────┐ │  │
│  │ │ ebpf-collector      │ │            │ │ ebpf-collector         │ │  │
│  │ │ (DaemonSet - BPF)   │ │            │ │ (DaemonSet - BPF)      │ │  │
│  │ └──────────┬──────────┘ │            │ └─────────────┬──────────┘ │  │
│  └────────────┼────────────┘            └───────────────┼────────────┘  │
│               │                                         │               │
│               └───────────────────┬─────────────────────┘               │
│                                   │ CSV file on hostPath                │
│                                   │ (/var/run/sentinel)                 │
│                                   ▼                                     │
│                ┌─────────────────────────────────────┐                  │
│                │ sentinel-worker Deployment          │                  │
│                │ (Inference, Fusion & Policy Engine) │                  │
│                └──────────────────▲──────────────────┘                  │
│                                   │ HTTP POST (:9090)                   │
│                                   │                                     │
│                ┌──────────────────┴──────────────────┐                  │
│                │  AI Workload Pods (SDK Instrumented) │                  │
│                │  - Any Python AI service            │                  │
│                └─────────────────────────────────────┘                  │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 🛠️ 2. Step-by-Step Integration in Your Project / Enterprise

### Step 1: Instrument Your AI Application Code (Python SDK)

To allow Sentinel to inspect application-level semantics (prompts, retrieved RAG chunks, and model responses), integrate the lightweight `sentinel-sdk` into your AI services.

#### 1. Install the SDK
Add `sentinel-sdk` to your project dependencies:
```bash
pip install sentinel-sdk
# or via uv:
uv add sentinel-sdk
```

#### 2. Instrument Your AI Agent / API Endpoint
In your application (FastAPI, Flask, LangChain, LlamaIndex, custom LLM wrapper):

```python
from sentinel_sdk import TelemetryClient

# Initialize client (points to the Sentinel worker Service in the cluster, or localhost)
# Raw manifests deploy the worker into namespace "sentinel"; Helm examples below use "sentinel-system".
sentinel_client = TelemetryClient(endpoint="http://sentinel-worker.sentinel.svc.cluster.local:9090")

async def handle_user_query(user_prompt: str):
    # 1. Track incoming AI interaction asynchronously (non-blocking)
    sentinel_client.track_event(
        agent_name="enterprise-support-bot",
        prompt=user_prompt,
        retrieved_chunks=4,
        retrieved_sensitivity=1.5,  # Heuristic score for data classification (0=Public, 2=Highly Restricted)
    )

    # 2. Proceed with standard LLM invocation
    response = await llm_chain.ainvoke({"query": user_prompt})

    # 3. Track completion output
    sentinel_client.track_event(
        agent_name="enterprise-support-bot",
        output_length=len(response.content)
    )

    return response
```

---

## ☸️ 3. Deploying Sentinel in Kubernetes

Sentinel can be deployed to Kubernetes using either the **Helm chart** or **raw Kubernetes manifests**. The two paths use different namespaces by default, so pick one and use it consistently:

- **Raw manifests** (`deployment/k8s/`) use the namespace `sentinel`, defined in `deployment/k8s/namespace.yaml`.
- **Helm and CLI examples** in this guide use `sentinel-system`, passed with `--namespace`.

### 1. Cluster Prerequisites
- **Permissions**: The eBPF collector DaemonSet runs with `privileged: true` and `hostPID: true`, so your cluster policy must allow privileged pods for that DaemonSet.
- **Tooling**: `helm` (v3+) or `kubectl`, and optionally the `sentinel` CLI.

---

### 2. Recommended: Deploying via Helm

Sentinel provides a Helm chart located at `deployment/helm/sentinel`.

#### A. Quickstart Deployment with Helm
Deploy Sentinel into the `sentinel-system` namespace with a single command:

```bash
helm upgrade --install sentinel ./deployment/helm/sentinel \
  --namespace sentinel-system \
  --create-namespace
```

Alternatively, deploy with Helm directly:
```bash
helm upgrade --install sentinel ./deployment/helm/sentinel -n sentinel-system --create-namespace
```

#### B. Enterprise Configuration via `values.yaml`
Customize deployment parameters by creating a `custom-values.yaml`:

```yaml
# custom-values.yaml
replicaCount: 3

image:
  worker:
    repository: my-registry.internal/sentinel/sentinel-core
    tag: 1.0.0
    pullPolicy: IfNotPresent
  ebpfCollector:
    repository: my-registry.internal/sentinel/sentinel-ebpf-collector
    tag: 1.0.0
    pullPolicy: IfNotPresent

enforcement:
  dryRun: true  # Set to false to enable process termination (SIGTERM). Pod isolation is not yet implemented.
  protectedNamespaces: "kube-system,sentinel-system,monitoring"

service:
  type: ClusterIP
  telemetryPort: 9090
  metricsPort: 8000

# Model settings: exported as environment variables to the worker.
# The Python code does not read these yet, so no model is downloaded automatically on main.
models:
  provider: "huggingface"
  hfRepo: "mukkss/sentinel-models"
  hfRevision: "main"
  cacheDir: "/app/models"

# Inline policy rules (see Section 4 for the format)
policyRules: |
  rules:
    - name: block_exfiltration_behavior
      priority: 1
      condition:
        behavior_risk: ">0.8"
      action: BLOCK
    - name: allow_safe
      priority: 2
      condition:
        prompt_risk: "<0.3"
        context_risk: "<0.3"
        access_risk: "<0.3"
      action: ALLOW
  default_action: REVIEW
```

Apply your custom configuration:
```bash
helm upgrade --install sentinel ./deployment/helm/sentinel \
  --namespace sentinel-system \
  --create-namespace \
  -f custom-values.yaml
```

#### C. Helm Resources Provisioned
The chart provisions these cluster resources:
- **Processing Worker (`Deployment`)**: Runs inference, fusion engine, and policy engine (`replicaCount` replicas). Exposes telemetry (`:9090`) and Prometheus metrics (`:8000`).
- **eBPF Collector (`DaemonSet`)**: Deployed with `hostPID: true` and `privileged: true` across nodes to capture raw process & kernel events.
- **Policy Rules (`ConfigMap`)**: Mounts `policyRules` into worker pods. Rules are read once at worker startup, so after changing `policyRules` you must restart the worker pods (for example, with `kubectl rollout restart` on the worker Deployment). Updating the ConfigMap alone does not reload them.

The chart does **not** create a Service. Helm users must add a `ClusterIP` Service that selects the worker pods and exposes ports `9090` (telemetry) and `8000` (metrics), named `sentinel-worker` in the release namespace so that the SDK endpoint above resolves. Alternatively, use the raw manifests in Section 3.3, which create that Service for you.

---

### 3. Alternative: Deploying via Raw Kubernetes Manifests (`kubectl`)

For GitOps workflows (ArgoCD / Flux) or manual manifest management, raw YAML files are organized in `deployment/k8s/`. These manifests use the namespace `sentinel`.

#### A. Create Namespace & RBAC Roles
```bash
kubectl apply -f deployment/k8s/namespace.yaml
kubectl apply -f deployment/k8s/rbac.yaml
```

#### B. Deploy Processing Worker & eBPF Collector
```bash
kubectl apply -f deployment/k8s/worker/
kubectl apply -f deployment/k8s/ebpf/
```

The worker Service (`deployment/k8s/worker/service.yaml`) is named `sentinel-worker` in namespace `sentinel`. Its in-cluster endpoint is `http://sentinel-worker.sentinel.svc.cluster.local:9090`.

#### C. Deploy Monitoring Stack (Prometheus & Grafana)
```bash
kubectl apply -f deployment/k8s/monitoring/
```

---

## 🔒 4. Enterprise Security Policy Customization

Security teams define rules declaratively in `policyRules` within Helm `values.yaml` or directly in `core/config/rules.yaml` without modifying application code. The format is:

- A top-level `rules:` list. Each item has a `name`, a `priority`, a `condition` mapping, and an `action`.
- `condition` maps a risk field to a comparison of the form `"<op><number>"` (for example, `"<0.3"`, `">0.8"`).
- `action` is one of `ALLOW`, `REVIEW`, or `BLOCK`.
- A top-level `default_action` (for example, `REVIEW`) applies when no rule matches.
- Valid fields: `prompt_risk`, `context_risk`, `output_risk`, `behavior_risk`, `keyword_risk`, `access_risk`.

```yaml
rules:
  # 1. Hard block data exfiltration behavior
  - name: block_exfiltration_behavior
    priority: 1
    condition:
      behavior_risk: ">0.8"
    action: BLOCK

  # 2. Hard block combined access and behavior risk
  - name: block_combined_attack
    priority: 2
    condition:
      access_risk: ">0.7"
      behavior_risk: ">0.6"
    action: BLOCK

  # 3. Send elevated prompt and context risk to manual review
  - name: review_suspicious_activity
    priority: 3
    condition:
      prompt_risk: ">0.4"
      context_risk: ">0.4"
    action: REVIEW

  # 4. Allow low-risk traffic
  - name: allow_safe
    priority: 4
    condition:
      prompt_risk: "<0.3"
      context_risk: "<0.3"
      access_risk: "<0.3"
    action: ALLOW

default_action: REVIEW
```

Rules are loaded at worker startup. To apply a change, update the rules and restart the worker.

### Safety Guardrails in Production
To prevent accidental outages:
- **`SENTINEL_ENFORCEMENT_DRY_RUN=true`** (or `enforcement.dryRun: true` in Helm): Logs verdicts without killing processes or isolating pods.
- **`SENTINEL_PROTECTED_NAMESPACES="kube-system,sentinel-system"`**: Ensures Sentinel never isolates core system infrastructure.

---

## 📊 5. Observability Integration

1. **Prometheus Metrics**: Scrape the worker's metrics endpoint on port `8000` (for example, `http://sentinel-worker:8000/metrics`) for:
   - `sentinel_events_total`: Event counts, labeled by `action` (`ALLOW`, `REVIEW`, `BLOCK`) and `risk_level`.
   - `sentinel_processing_latency_seconds`: Processing latency.
2. **Grafana Dashboards**: Import the dashboard JSON from `observability/grafana/dashboards/` (for example, `sentinel_overview.json`). The raw manifests in `deployment/k8s/monitoring/` deploy Prometheus and Grafana.
3. **Structured Verdict Logs**: Verdicts are emitted as structured JSON lines on stdout. A log shipper such as Fluent Bit or Vector can collect them and forward them to your SIEM or log platform. Sentinel has no built-in exporter for Splunk, Datadog, or Elastic.

---

## 🏁 Summary Checklist for Onboarding

- [ ] Confirm target clusters allow the eBPF collector to run `privileged: true` with `hostPID: true`.
- [ ] Install `sentinel-sdk` in AI services and instrument event entrypoints.
- [ ] Deploy Sentinel via Helm (`helm upgrade --install sentinel ./deployment/helm/sentinel -n sentinel-system`) or the raw manifests in `deployment/k8s/` (namespace `sentinel`).
- [ ] If using Helm, add a Service named `sentinel-worker` that exposes ports `9090` and `8000`, since the chart does not create one.
- [ ] Configure `values.yaml` for initial **Dry-Run Mode** (`enforcement.dryRun: true`).
- [ ] Wire up Prometheus scraping (`:8000/metrics`) and import the Grafana dashboards from `observability/grafana/dashboards/`.
- [ ] Review security alerts for 48 hours, tune policy thresholds, restart the worker after each rules change, and enable live **Enforcement Mode** (`enforcement.dryRun: false`).
