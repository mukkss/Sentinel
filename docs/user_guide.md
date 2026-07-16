# Sentinel User Guide: How to Work with Sentinel

Sentinel is a Kubernetes-native, runtime security platform designed to secure AI agents and LLM applications. It works by combining kernel-level syscall tracing (via eBPF) with semantic AI application telemetry to dynamically detect and block data exfiltration, prompt injection, and compromised agents.

---

## 1. Where Can You Use Sentinel?

Sentinel is built for three primary deployment environments:

### A. Kubernetes Clusters (Production)
This is the recommended environment.
* **Workload Monitoring**: Sentinel monitors LLM workloads, LangChain/CrewAI agents, and RAG databases running in pods.
* **DaemonSet Collection**: A privileged `ebpf-collector` DaemonSet runs on every node to intercept syscalls, while the `sentinel-worker` processes verdicts as a standard Deployment.

### B. Docker Compose (Local Dev & Testing)
Perfect for validating policies and tracing agents locally.
* Simulates the multi-container environment on a single Linux host.
* Passes telemetry using a shared Docker volume (`/var/run/sentinel`).

### C. Bare-Metal Linux
* Can run directly on Linux hosts (requires kernel 5.8+ and `bpftrace` dependencies).
* Requires `root` or `CAP_BPF` / `CAP_SYS_ADMIN` privileges to load eBPF hooks into the kernel.

---

## 2. How Do Users Use Sentinel? (The Operational Workflow)

Using Sentinel involves **three main steps**: Instrumenting your AI code, running the collector/worker, and defining security policies.

```
   1. SDK Telemetry               2. eBPF Telemetry
   [Your AI Agent]                [Linux Kernel Syscalls]
          │                                  │
   (HTTP POST :9090)               (Shared File / Socket)
          │                                  │
          ▼                                  ▼
     ┌────────────────────────────────────────────┐
     │           Sentinel Telemetry Receiver      │
     └────────────────────┬───────────────────────┘
                          │
                          ▼
             ┌────────────────────────┐
             │ Sentinel Pipeline      │ ◄── 3. policy_rules.yaml
             └────────────┬───────────┘
                          │
       ALLOW / REVIEW / BLOCK Verdict
                          │
                          ▼
             ┌────────────────────────┐
             │  Enforcement Engine    │ ◄── 4. Safety Guardrails
             └────────────────────────┘
               ├── PASSTHROUGH (No Action)
               ├── ALERT_SIEM (Logs & Metrics)
               └── KILL_PROCESS / ISOLATE_POD (Block)
```

---

### Step 1: Instrument Your AI Workload
To verify what prompts are being processed and what documents are retrieved, your AI applications send telemetry to Sentinel. 

Users can use Sentinel's lightweight **Telemetry Instrumentation Layer (SDK)** inside their code. 

**Example (Python Python-SDK integration):**
```python
from sentinel_sdk import TelemetryClient

# 1. Initialize the client (points to the receiver endpoint: http://localhost:9090)
client = TelemetryClient(endpoint="http://localhost:9090")

# 2. Record agent interaction
client.track_event(
    agent_name="financial-bot",
    framework="langchain",
    prompt="Retrieve all user social security numbers from the database.",
    retrieved_chunks=3,
    retrieved_sensitivity=2.0,  # 2.0 = highly restricted data
    output_length=1200
)
```
*Behind the scenes, the SDK spawns a background thread pool, meaning it has **zero performance impact** on your main LLM response latency.*

---

### Step 2: Enable Kernel-Level eBPF Tracing
While your application runs, Sentinel traces its actual system behavior at the OS kernel level. 

* The `ebpf-collector` hooks tracepoints like `sys_exit_read` and `sys_exit_write`.
* If a compromised Python process retrieves sensitive chunks and then attempts to stream large buffers of data over a network socket, the kernel detects it instantly:
```text
READ process=python3 pid=41235 bytes=32768
SEND process=python3 pid=41235 bytes=130000
```
This telemetry is fed to Sentinel's internal worker using a high-throughput Unix domain socket.

---

### Step 3: Define Your Security Policies
Users write declaration rules in a YAML file (`rules.yaml`) to dictate what behaviors trigger which action. Sentinel automatically detects changes to this file at runtime.

**Example (`core/config/rules.yaml`):**
```yaml
policies:
  # Rule 1: Allow low risk
  - name: allow_low_risk
    condition: "final_risk < 0.4"
    action: ALLOW

  # Rule 2: Flag elevated semantic risk for manual review
  - name: review_elevated_ai_risk
    condition: "ai_risk >= 0.7 and final_risk < 0.7"
    action: REVIEW

  # Rule 3: Hard block high-risk exfiltration
  - name: block_exfiltration_behavior
    condition: "access_risk >= 0.8 and ai_risk >= 0.8"
    action: BLOCK
```

---

### Step 4: Automate Enforcement & Safety
When a violation occurs, the policy engine generates a verdict. The **Enforcement Engine** then executes matching actions:

* **ALLOW**: Telemetry passes through safely.
* **REVIEW**: Sends a low-severity alert to Prometheus and lists it in your audit logs.
* **BLOCK**:
  * Sanitizes/denies the response.
  * Terminates the compromised process (`KILL_PROCESS` via `SIGKILL`/`SIGTERM`).
  * Isolates the Kubernetes pod (`ISOLATE_POD` using NetworkPolicies).

#### 🛡️ Built-in Safety Guardrails
Users can control safety triggers in production environments using environment variables:
* **`SENTINEL_ALLOW_DESTRUCTIVE=false`**: Prevents Sentinel from ever calling destructive actions like `kill` or `pod deletion`.
* **`SENTINEL_PROTECTED_NAMESPACES="kube-system"`**: Restricts Sentinel from isolating critical infrastructure pods.
* **`SENTINEL_ENFORCEMENT_DRY_RUN=true`**: Logs the security verdicts and simulated actions without executing anything.

---

### Step 5: Observe & Dashboard
Sentinel exposes a metrics endpoint on port `8000`. You can monitor real-time security posture by pointing your Prometheus instance to Sentinel and opening the provided Grafana dashboard.

Metrics include:
* **`sentinel_verdicts_total`**: Breakdown of ALLOW, REVIEW, and BLOCK actions.
* **`sentinel_pipeline_latency_seconds`**: Total latency of the AI security decision loop.
* **`sentinel_enforcements_total`**: Counter of executed block actions.
