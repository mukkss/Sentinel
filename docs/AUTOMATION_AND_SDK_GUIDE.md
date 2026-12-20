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

### Sentinel CLI (`sentinel`)
The CLI is defined in `core/cli/main.py` (Typer app `sentinel`). The root `pyproject.toml` declares the `sentinel` console script (`cli.main:app`). From a checkout, run it with:
```bash
cd core && uv run python -m cli.main --help
```

The root `pyproject.toml` declares a `sentinel` console script, but the root project has no build backend, so a plain install does not create the command. Run the CLI with: `cd core && uv run python -m cli.main --help`

Top-level help (a readable rendering of `python -m cli.main --help`):
```text
Usage: python -m cli.main [OPTIONS] COMMAND [ARGS]...

Sentinel — Runtime LLM Security Platform CLI

Options:
  --help    Show this message and exit.

Commands:
  init     Initialize a new Sentinel local workspace (sentinel.yaml,
           docker-compose.yml, policy/, config/, models/).
  doctor   Check this host for Sentinel prerequisites (Python, Linux kernel,
           BTF, Docker).
  deploy   Deploy Sentinel automatically (Docker Compose or Kubernetes Helm
           Chart).
```

#### `sentinel init`
Creates `sentinel.yaml`, `docker-compose.yml`, `policy/rules.yaml`, and the `config/`, `policy/`, and `models/` directories. Existing files are left unchanged.

| Option | Description |
|---|---|
| `-d, --dir <str>` | Target directory for workspace initialization (default: `.`) |

#### `sentinel doctor`
Checks the host and exits non-zero if a required check fails. Checks:
- **Python**: version is 3.10 or newer (required).
- **Linux Kernel**: version is 5.8 or newer (warning otherwise).
- **BTF Support**: `/sys/kernel/btf/vmlinux` exists (warning otherwise).
- **Docker Engine / Docker Daemon**: `docker` is on `PATH` and `docker info` succeeds (required).

Options: `--help` only.

#### `sentinel deploy`
Deploys to one target. Passing both `--local` and `--k8s` exits with code 2.

| Option | Description |
|---|---|
| `-l, --local` | Run `docker compose up -d` in the current directory (must contain `docker-compose.yml`, e.g. the repository root or a directory created by `sentinel init`). |
| `-k, --k8s` | Run `helm upgrade --install sentinel ./deployment/helm/sentinel --namespace <ns> --create-namespace` from the repository root. |
| `-n, --namespace <str>` | Kubernetes target namespace (default: `sentinel-system`) |

```bash
sentinel deploy --local
sentinel deploy --k8s --namespace sentinel-system
```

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
