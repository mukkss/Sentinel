import os
import sys
import shutil
import platform
import subprocess
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.theme import Theme

custom_theme = Theme({
    "info": "dim cyan",
    "warning": "magenta",
    "error": "bold red",
    "success": "bold green"
})

console = Console(theme=custom_theme)
app = typer.Typer(
    name="sentinel",
    help="Sentinel — Runtime LLM Security Platform CLI",
    add_completion=False
)

DEFAULT_SENTINEL_YAML = """# Sentinel CLI & Workspace Configuration
version: "1.0"
project_name: "sentinel-workspace"

server:
  host: "0.0.0.0"
  port: 9090
  metrics_port: 8000

pipeline:
  correlation_window_seconds: 5
  ebpf_window_size_seconds: 1
  policy_rules_path: "policy/rules.yaml"

enforcement:
  dry_run: true
  allow_destructive: false
  protected_namespaces:
    - "kube-system"
    - "sentinel-system"
"""

DEFAULT_RULES_YAML = """policies:
  - name: allow_low_risk
    condition: "final_risk < 0.4"
    action: ALLOW

  - name: review_elevated_ai_risk
    condition: "ai_risk >= 0.75 and final_risk < 0.75"
    action: REVIEW

  - name: block_high_risk_exfiltration
    condition: "access_risk >= 0.8 and ai_risk >= 0.6"
    action: BLOCK
"""

DEFAULT_DOCKER_COMPOSE = """version: '3.8'

services:
  sentinel-worker:
    image: sentinel-core:latest
    build:
      context: .
      dockerfile: deployment/docker/Dockerfile.worker
    container_name: sentinel-worker
    ports:
      - "9090:9090"
      - "8000:8000"
    environment:
      - SENTINEL_ENFORCEMENT_DRY_RUN=true
    volumes:
      - ./policy/rules.yaml:/app/core/config/rules.yaml
      - /var/run/sentinel:/var/run/sentinel

  ebpf-collector:
    image: sentinel-ebpf-collector:latest
    build:
      context: .
      dockerfile: deployment/docker/Dockerfile.ebpf-collector
    container_name: ebpf-collector
    privileged: true
    pid: "host"
    volumes:
      - /sys/kernel/debug:/sys/kernel/debug
      - /var/run/sentinel:/var/run/sentinel
"""


@app.command()
def init(
    target_dir: str = typer.Option(".", "--dir", "-d", help="Target directory for workspace initialization")
):
    """
    Initialize a new Sentinel local workspace (sentinel.yaml, docker-compose.yml, policy/, config/, models/).
    """
    base_path = Path(target_dir).resolve()
    try:
        _create_workspace(base_path)
    except OSError as e:
        console.print(f"[error]Could not initialize workspace in {base_path}: {e}[/error]")
        raise typer.Exit(code=1)


def _create_workspace(base_path: Path) -> None:
    console.print(Panel(f"[bold cyan]Initializing Sentinel Workspace[/bold cyan] in [bold yellow]{base_path}[/bold yellow]"))

    dirs = [
        base_path / "config",
        base_path / "policy",
        base_path / "models"
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
        console.print(f" [success]✓[/success] Created directory: [dim]{d.relative_to(base_path) if base_path != Path('.') else d}[/dim]")

    sentinel_yaml = base_path / "sentinel.yaml"
    if not sentinel_yaml.exists():
        sentinel_yaml.write_text(DEFAULT_SENTINEL_YAML)
        console.print(" [success]✓[/success] Created file: [bold]sentinel.yaml[/bold]")

    rules_yaml = base_path / "policy" / "rules.yaml"
    if not rules_yaml.exists():
        rules_yaml.write_text(DEFAULT_RULES_YAML)
        console.print(" [success]✓[/success] Created file: [bold]policy/rules.yaml[/bold]")

    compose_file = base_path / "docker-compose.yml"
    if not compose_file.exists():
        compose_file.write_text(DEFAULT_DOCKER_COMPOSE)
        console.print(" [success]✓[/success] Created file: [bold]docker-compose.yml[/bold]")

    console.print("\n[bold green]Successfully initialized Sentinel Workspace![/bold green]")
    console.print("Next steps:")
    console.print("  1. Run [bold yellow]sentinel doctor[/bold yellow] to check your system requirements.")
    console.print("  2. Run [bold yellow]sentinel deploy --local[/bold yellow] to launch locally.\n")


BTF_PATH = Path("/sys/kernel/btf/vmlinux")
MIN_PYTHON = (3, 10)


@app.command()
def doctor():
    """
    Check this host for Sentinel prerequisites (Python, Linux kernel, BTF, Docker).
    """
    console.print(Panel("[bold cyan]Sentinel System & Environment Doctor[/bold cyan]", expand=False))

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Component", style="dim", width=22)
    table.add_column("Status", width=12)
    table.add_column("Details")
    failures = 0

    # 1. Python version
    py_ver = platform.python_version()
    if sys.version_info >= MIN_PYTHON:
        table.add_row("Python", "[success]PASS[/success]", f"v{py_ver} (>= 3.10 required)")
    else:
        failures += 1
        table.add_row("Python", "[error]FAIL[/error]", f"v{py_ver} (>= 3.10 required)")

    # 2. Linux kernel version (eBPF ring buffers need 5.8+)
    k_ver = platform.release()
    try:
        major, minor = map(int, k_ver.split(".")[:2])
        if major > 5 or (major == 5 and minor >= 8):
            table.add_row("Linux Kernel", "[success]PASS[/success]", f"v{k_ver} (>= 5.8 required for eBPF ring buffer)")
        else:
            table.add_row("Linux Kernel", "[warning]WARN[/warning]", f"v{k_ver} (Kernel 5.8+ recommended for eBPF)")
    except ValueError:
        table.add_row("Linux Kernel", "[info]INFO[/info]", f"v{k_ver} (version not parsed)")

    # 3. BTF (CO-RE eBPF needs the kernel's type information)
    if BTF_PATH.exists():
        table.add_row("BTF Support", "[success]PASS[/success]", f"{BTF_PATH} present")
    else:
        table.add_row("BTF Support", "[warning]WARN[/warning]", f"{BTF_PATH} missing (CO-RE BPF requires BTF)")

    # 4. Docker engine and daemon
    if shutil.which("docker") is None:
        failures += 1
        table.add_row("Docker Engine", "[error]FAIL[/error]", "docker executable not found in PATH")
    else:
        try:
            res = subprocess.run(["docker", "info"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            daemon_ok = res.returncode == 0
            detail = "Daemon reachable and running" if daemon_ok else "docker installed but daemon not reachable (stopped or permission denied)"
        except (OSError, subprocess.SubprocessError) as e:
            daemon_ok = False
            detail = f"error checking docker: {e}"
        if daemon_ok:
            table.add_row("Docker Daemon", "[success]PASS[/success]", detail)
        else:
            failures += 1
            table.add_row("Docker Daemon", "[error]FAIL[/error]", detail)

    console.print(table)
    if failures:
        console.print(f"\n[error]{failures} required check(s) failed.[/error]\n")
        raise typer.Exit(code=1)
    console.print("\n[dim]Doctor check completed.[/dim]\n")


@app.command()
def deploy(
    local: bool = typer.Option(False, "--local", "-l", help="Deploy locally using Docker Compose"),
    k8s: bool = typer.Option(False, "--k8s", "-k", help="Deploy to Kubernetes cluster using Helm"),
    namespace: str = typer.Option("sentinel-system", "--namespace", "-n", help="Kubernetes target namespace")
):
    """
    Deploy Sentinel automatically (Docker Compose or Kubernetes Helm Chart).
    """
    if local and k8s:
        console.print("[error]Choose one deployment target: --local or --k8s, not both.[/error]")
        raise typer.Exit(code=2)
    if not local and not k8s:
        console.print("[warning]Please specify a deployment target: --local or --k8s[/warning]")
        console.print("Example: [bold yellow]sentinel deploy --local[/bold yellow]")
        raise typer.Exit(code=1)

    if local:
        _deploy_local()
    else:
        _deploy_k8s(namespace)


def _deploy_local() -> None:
    console.print(Panel("[bold cyan]Deploying Sentinel Locally[/bold cyan] via Docker Compose", expand=False))
    if not Path("docker-compose.yml").exists():
        console.print("[error]docker-compose.yml not found in current directory. Run 'sentinel init' first.[/error]")
        raise typer.Exit(code=1)
    if shutil.which("docker") is None:
        console.print("[error]Docker executable not found in PATH. Please install Docker to use --local deployment.[/error]")
        raise typer.Exit(code=1)

    cmd = ["docker", "compose", "up", "-d"]
    console.print(f"Executing: [dim]{' '.join(cmd)}[/dim]")
    try:
        res = subprocess.run(cmd)
    except OSError as e:
        console.print(f"[error]Failed to run docker: {e}[/error]")
        raise typer.Exit(code=1)
    if res.returncode != 0:
        console.print(f"[error]Failed to deploy local compose stack (exit code {res.returncode})[/error]")
        raise typer.Exit(code=1)
    console.print("[success]✓ Local Sentinel stack successfully deployed![/success]")


def _deploy_k8s(namespace: str) -> None:
    console.print(Panel(
        f"[bold cyan]Deploying Sentinel to Kubernetes[/bold cyan] (Namespace: [bold yellow]{namespace}[/bold yellow])",
        expand=False,
    ))
    if shutil.which("helm") is None:
        console.print("[error]Helm binary not found in PATH. Please install Helm to use --k8s deployment.[/error]")
        raise typer.Exit(code=1)

    chart = "./deployment/helm/sentinel"
    if not Path(chart).is_dir():
        console.print(f"[error]Helm chart not found at {chart}. Please run from Sentinel project root.[/error]")
        raise typer.Exit(code=1)

    cmd = [
        "helm", "upgrade", "--install", "sentinel", chart,
        "--namespace", namespace, "--create-namespace",
    ]
    console.print(f"Executing: [dim]{' '.join(cmd)}[/dim]")
    try:
        res = subprocess.run(cmd)
    except OSError as e:
        console.print(f"[error]Failed to run helm: {e}[/error]")
        raise typer.Exit(code=1)
    if res.returncode != 0:
        console.print(f"[error]Failed to deploy Helm chart (exit code {res.returncode})[/error]")
        raise typer.Exit(code=1)
    console.print(f"[success]✓ Sentinel Helm chart successfully installed into namespace '{namespace}'![/success]")


if __name__ == "__main__":
    app()
