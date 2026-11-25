import importlib.util
import json
from pathlib import Path
import shlex
import shutil

import pytest


PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("install_local", PROJECT / "scripts/install_local.py")
install_local = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(install_local)


def _project(root: Path) -> Path:
    project = root / "checkout"
    package = project / "src/gemini_local_mcp"
    package.mkdir(parents=True)
    (package / "stdio.py").write_text("# reviewed package source\n", encoding="utf-8")
    (project / "config.example.json").write_text(json.dumps({
        "host": "127.0.0.1", "port": 18792, "public_url": "https://example.test",
        "workspaces": [{"id": "demo-project", "path": str(project), "access": "read_write", "terminal": True}],
    }), encoding="utf-8")
    return project


def _mock_runtime(monkeypatch, project: Path):
    calls = {"run": [], "check_output": []}
    installed = None

    monkeypatch.setattr(install_local.shutil, "which", lambda name: "/mock/uv" if name == "uv" else None)

    def run(command, *, cwd, check, env=None):
        nonlocal installed
        calls["run"].append((command, cwd, env, check))
        if command[0] != "/mock/uv":
            return
        runtime = Path(env["UV_PROJECT_ENVIRONMENT"])
        (runtime / "bin").mkdir(parents=True)
        (runtime / "bin/python").write_text("mock python\n", encoding="utf-8")
        installed = runtime / "lib/python/site-packages/gemini_local_mcp"
        shutil.copytree(project / "src/gemini_local_mcp", installed)

    def check_output(command, *, cwd, text):
        calls["check_output"].append((command, cwd, text))
        return str(installed) if len(calls["check_output"]) == 1 else ""

    monkeypatch.setattr(install_local.subprocess, "run", run)
    monkeypatch.setattr(install_local.subprocess, "check_output", check_output)
    return calls


def test_legacy_call_defaults_to_current_project_file_mode_and_offline(tmp_path, monkeypatch):
    project = _project(tmp_path)
    destination = tmp_path / "private" / "runtime"
    calls = _mock_runtime(monkeypatch, project)

    receipt = install_local.install(project, destination)

    command = calls["run"][0][0]
    assert "--offline" in command
    assert command[command.index("--python") + 1] == "3.14"
    assert "--no-editable" in command and "--frozen" in command
    config = json.loads((destination / "config.json").read_text())
    assert config["workspaces"] == [{"id": "demo-project", "path": str(project),
                                      "access": "read_write", "terminal": False}]
    assert receipt["scope"] == [str(project)]
    launcher = (destination / "launch").read_text()
    launch_command = shlex.split(launcher.splitlines()[-1])
    assert launch_command[0] == "exec"
    assert launch_command[1:] == [
        str(destination / "runtime/bin/python"), "-I", "-m", "gemini_local_mcp.stdio",
        "--config", str(destination / "config.json"),
    ]
    assert (destination / "config.json").stat().st_mode & 0o777 == 0o600
    assert (destination / "receipt.json").stat().st_mode & 0o777 == 0o600


def test_explicit_options_scope_only_one_selected_workspace_and_allow_locked_downloads(tmp_path, monkeypatch):
    project = _project(tmp_path)
    workspace = tmp_path / "approved"
    workspace.mkdir()
    destination = tmp_path / "private" / "runtime"
    calls = _mock_runtime(monkeypatch, project)

    install_local.install(project, destination, workspace=workspace, workspace_id="approved-project",
                          access="read_only", public_url="https://portable.example", python="3.13",
                          allow_download=True)

    command = calls["run"][0][0]
    assert "--offline" not in command
    assert command[command.index("--python") + 1] == "3.13"
    config = json.loads((destination / "config.json").read_text())
    assert config["public_url"] == "https://portable.example"
    assert config["workspaces"] == [{"id": "approved-project", "path": str(workspace),
                                      "access": "read_only", "terminal": False}]


@pytest.mark.parametrize("relative", [True, False])
def test_rejects_noncanonical_workspace_and_runtime_workspace_overlap(tmp_path, monkeypatch, relative):
    project = _project(tmp_path)
    _mock_runtime(monkeypatch, project)
    destination = tmp_path / "private" / "runtime"

    bad_workspace = Path("relative") if relative else project / ".." / "checkout"
    with pytest.raises(ValueError, match="canonical|absolute"):
        install_local.install(project, destination, workspace=bad_workspace)
    assert not destination.exists()

    destination_inside_grant = project / "runtime"
    with pytest.raises(ValueError, match="separate"):
        install_local.install(project, destination_inside_grant)
    assert not destination_inside_grant.exists()

    grant = tmp_path / "approved"
    grant.mkdir()
    destination_inside_grant = grant / "runtime"
    with pytest.raises(ValueError, match="separate"):
        install_local.install(project, destination_inside_grant, workspace=grant)
    assert not destination_inside_grant.exists()


def test_refuses_to_replace_existing_install(tmp_path, monkeypatch):
    project = _project(tmp_path)
    calls = _mock_runtime(monkeypatch, project)
    destination = tmp_path / "private" / "runtime"
    destination.mkdir(parents=True)

    with pytest.raises(FileExistsError, match="replace"):
        install_local.install(project, destination)

    assert calls["run"] == []


def test_sandbox_preflight_reports_binary_failure(monkeypatch):
    monkeypatch.setattr(install_local, "require_macos_seatbelt", lambda: None)

    def unavailable(*args, **kwargs):
        raise OSError("synthetic sandbox failure")

    monkeypatch.setattr(install_local.subprocess, "run", unavailable)
    with pytest.raises(RuntimeError, match="macOS Seatbelt could not start"):
        install_local.check_sandbox()
