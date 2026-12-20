# Sentinel Automation & Deployment Guide

This guide covers installing the Sentinel Python SDK, deploying Sentinel locally with Docker Compose or to Kubernetes with Helm.

---

## 📦 1. Python SDK Installation (No PyPI Required)

If `sentinel-sdk` is not published to PyPI, teams can install it directly from your Git repository or local source. The package name is `sentinel-sdk`, version `0.1.0`.

### Option A: Directly from Git (Recommended)
Add this to your project's `requirements.txt`:
```text
sentinel-sdk @ git+https://github.com/mukkss/Sentinel.git#subdirectory=sdk/python
```
Or run directly:
```bash
pip install git+https://github.com/mukkss/Sentinel.git#subdirectory=sdk/python
```

### Option B: Build Local Wheel (`.whl`)
```bash
cd sdk/python
python -m build
pip install dist/sentinel_sdk-0.1.0-py3-none-any.whl
```

### Client class
`TelemetryClient` is an alias of `SentinelInstrumentation` (see `sdk/python/sentinel_sdk/client.py`).

### Authentication
If `SENTINEL_TELEMETRY_TOKEN` is set on the worker, SDK clients must send the same token, either through the constructor argument `token=` or the `SENTINEL_TELEMETRY_TOKEN` environment variable. Otherwise the worker rejects requests with `401`.

---

## 🛠️ 2. Local and Kubernetes Deployment

### Local (Docker Compose)
Run the stack from the repository root, where `docker-compose.yml` lives:
```bash
docker compose up -d
```

### Kubernetes (Helm)
See section 3 below.

---

## ☸️ 3. Helm Chart Deployment

Sentinel includes a pre-packaged Helm chart under `deployment/helm/sentinel`. Run `helm lint` on the chart before installing.

```bash
# Validate the chart first
helm lint ./deployment/helm/sentinel

# Single-command Helm installation
helm install sentinel ./deployment/helm/sentinel \
  --namespace sentinel-system \
  --create-namespace
```
