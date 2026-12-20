import subprocess
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

import cli.main as cli_main
from cli.main import app

runner = CliRunner()


def _completed(returncode=0):
    return subprocess.CompletedProcess(args=[], returncode=returncode)


@pytest.fixture
def btf_present(tmp_path, monkeypatch):
    btf = tmp_path / "vmlinux"
    btf.write_bytes(b"")
    monkeypatch.setattr(cli_main, "BTF_PATH", btf)
    return btf


@pytest.fixture
def btf_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(cli_main, "BTF_PATH", tmp_path / "no-such-vmlinux")


# --- help -------------------------------------------------------------------

def test_cli_help():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Sentinel — Runtime LLM Security Platform CLI" in result.output
    for command in ("init", "doctor", "deploy"):
        assert command in result.output


# --- init -------------------------------------------------------------------

def test_cli_init(tmp_path):
    target = tmp_path / "test_workspace"
    result = runner.invoke(app, ["init", "-d", str(target)])
    assert result.exit_code == 0
    assert (target / "sentinel.yaml").exists()
    assert (target / "docker-compose.yml").exists()
    assert (target / "policy" / "rules.yaml").exists()
    assert (target / "models").exists()


def test_cli_init_fails_cleanly_when_target_is_a_file(tmp_path):
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x")
    result = runner.invoke(app, ["init", "-d", str(blocker)])
    assert result.exit_code == 1
    assert "Could not initialize workspace" in result.output


# --- doctor -----------------------------------------------------------------

def test_doctor_happy_path(btf_present):
    with patch("cli.main.shutil.which", return_value="/usr/bin/docker"), \
         patch("cli.main.subprocess.run", return_value=_completed(0)) as run:
        result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "Python" in result.output
    assert "Linux Kernel" in result.output
    assert "BTF Support" in result.output
    assert "Docker Daemon" in result.output
    assert "FAIL" not in result.output
    run.assert_called_once()
    assert run.call_args.args[0] == ["docker", "info"]


def test_doctor_fails_when_docker_missing(btf_present):
    with patch("cli.main.shutil.which", return_value=None), \
         patch("cli.main.subprocess.run") as run:
        result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert "Docker" in result.output
    assert "FAIL" in result.output
    run.assert_not_called()


def test_doctor_fails_when_docker_daemon_unreachable(btf_present):
    with patch("cli.main.shutil.which", return_value="/usr/bin/docker"), \
         patch("cli.main.subprocess.run", return_value=_completed(1)):
        result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1
    assert "FAIL" in result.output


def test_doctor_warns_but_passes_without_btf(btf_missing):
    with patch("cli.main.shutil.which", return_value="/usr/bin/docker"), \
         patch("cli.main.subprocess.run", return_value=_completed(0)):
        result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "WARN" in result.output
    assert "missing" in result.output


# --- deploy common ----------------------------------------------------------

def test_deploy_requires_a_target():
    result = runner.invoke(app, ["deploy"])
    assert result.exit_code == 1
    assert "--local or --k8s" in result.output


def test_deploy_rejects_both_targets():
    result = runner.invoke(app, ["deploy", "--local", "--k8s"])
    assert result.exit_code == 2


# --- deploy --local ---------------------------------------------------------

def test_deploy_local_happy_path(tmp_path, monkeypatch):
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value="/usr/bin/docker"), \
         patch("cli.main.subprocess.run", return_value=_completed(0)) as run:
        result = runner.invoke(app, ["deploy", "--local"])
    assert result.exit_code == 0
    run.assert_called_once()
    assert run.call_args.args[0] == ["docker", "compose", "up", "-d"]


def test_deploy_local_fails_without_compose_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.subprocess.run") as run:
        result = runner.invoke(app, ["deploy", "--local"])
    assert result.exit_code == 1
    assert "docker-compose.yml not found" in result.output
    run.assert_not_called()


def test_deploy_local_fails_without_docker(tmp_path, monkeypatch):
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value=None), \
         patch("cli.main.subprocess.run") as run:
        result = runner.invoke(app, ["deploy", "--local"])
    assert result.exit_code == 1
    assert "Docker" in result.output
    run.assert_not_called()


def test_deploy_local_fails_when_compose_fails(tmp_path, monkeypatch):
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value="/usr/bin/docker"), \
         patch("cli.main.subprocess.run", return_value=_completed(1)):
        result = runner.invoke(app, ["deploy", "--local"])
    assert result.exit_code == 1
    assert "Failed to deploy local compose stack" in result.output


# --- deploy --k8s -----------------------------------------------------------

def _make_chart(root):
    (root / "deployment" / "helm" / "sentinel").mkdir(parents=True)


def test_deploy_k8s_happy_path(tmp_path, monkeypatch):
    _make_chart(tmp_path)
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value="/usr/bin/helm"), \
         patch("cli.main.subprocess.run", return_value=_completed(0)) as run:
        result = runner.invoke(app, ["deploy", "--k8s", "--namespace", "demo"])
    assert result.exit_code == 0
    run.assert_called_once()
    assert run.call_args.args[0] == [
        "helm", "upgrade", "--install", "sentinel", "./deployment/helm/sentinel",
        "--namespace", "demo", "--create-namespace",
    ]


def test_deploy_k8s_fails_without_helm(tmp_path, monkeypatch):
    _make_chart(tmp_path)
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value=None), \
         patch("cli.main.subprocess.run") as run:
        result = runner.invoke(app, ["deploy", "--k8s"])
    assert result.exit_code == 1
    assert "Helm binary not found" in result.output
    run.assert_not_called()


def test_deploy_k8s_fails_without_chart(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value="/usr/bin/helm"), \
         patch("cli.main.subprocess.run") as run:
        result = runner.invoke(app, ["deploy", "--k8s"])
    assert result.exit_code == 1
    assert "Helm chart not found" in result.output
    run.assert_not_called()


def test_deploy_k8s_fails_when_helm_fails(tmp_path, monkeypatch):
    _make_chart(tmp_path)
    monkeypatch.chdir(tmp_path)
    with patch("cli.main.shutil.which", return_value="/usr/bin/helm"), \
         patch("cli.main.subprocess.run", return_value=_completed(1)):
        result = runner.invoke(app, ["deploy", "--k8s"])
    assert result.exit_code == 1
    assert "Failed to deploy Helm chart" in result.output


def test_cli_init_never_overwrites_existing_sentinel_yaml(tmp_path):
    target = tmp_path / "workspace"
    target.mkdir()
    existing = target / "sentinel.yaml"
    existing.write_text("ORIGINAL")
    result = runner.invoke(app, ["init", "-d", str(target)])
    assert result.exit_code == 0
    assert existing.read_text() == "ORIGINAL"
