import json
import os
from pathlib import Path
import secrets
import signal
import socket
import time

import pytest

from gemini_local_mcp import workspaces
from gemini_local_mcp.config import canonical_workspace_directory, paths_overlap


@pytest.fixture(autouse=True)
def isolate_launchd_queries(monkeypatch):
    """Synthetic runtimes must never inspect a production job with the same label."""
    monkeypatch.setattr(workspaces, "_launchctl_print", lambda label: None)


def private_runtime(tmp_path: Path, *, terminal: bool = True):
    root = tmp_path / "private runtime"
    root.mkdir(mode=0o700)
    grants = tmp_path / "grants"
    grants.mkdir(mode=0o700)
    project = grants / "project"
    project.mkdir()
    state = root / "state"
    state.mkdir(mode=0o700)
    auth = root / "auth.json"
    auth.write_text(json.dumps({
        "client_id": "synthetic.apps.googleusercontent.com", "client_secret": "synthetic-secret",
        "owner_sub": "", "signing_key": "synthetic-signing-key", "storage_key": "synthetic-storage-key",
        "allowed_client_redirect_uris": [],
    }))
    auth.chmod(0o600)
    config = root / "config.json"
    config.write_text(json.dumps({
        "host": "127.0.0.1", "port": 18792, "public_url": "https://validation.example.invalid",
        "workspaces": [{"id": "project", "path": str(project), "access": "read_write",
                        "terminal": terminal}],
    }, indent=2) + "\n")
    config.chmod(0o600)
    return root, config, auth, state, project, grants


def cli(config: Path, auth: Path, state: Path, *args: str) -> int:
    return workspaces.main(["--config", str(config), "--auth-file", str(auth),
                            "--state-directory", str(state), *args])


def read_config(path: Path) -> dict:
    return json.loads(path.read_text())


def test_list_outputs_all_permissions_and_canonical_paths(tmp_path, capsys):
    root, config, auth, state, project, _ = private_runtime(tmp_path)
    assert cli(config, auth, state, "list") == 0
    result = json.loads(capsys.readouterr().out)
    assert result == {"workspaces": [{"id": "project", "path": str(project),
                                      "access": "read_write", "terminal": True}]}
    assert (root / ".config.lock").stat().st_mode & 0o777 == 0o600


def test_add_defaults_read_only_without_terminal_and_writes_private_atomically(tmp_path, capsys):
    root, config, auth, state, _, grants = private_runtime(tmp_path)
    reference = grants / "reference"
    reference.mkdir()
    before = config.stat().st_ino
    assert cli(config, auth, state, "add", str(reference), "--id", "reference") == 0
    result = json.loads(capsys.readouterr().out)
    assert result["workspaces"][1] == {"id": "reference", "path": str(reference),
                                       "access": "read_only", "terminal": False}
    assert config.stat().st_ino != before
    assert config.stat().st_mode & 0o777 == 0o600
    assert (root / ".config.lock").stat().st_mode & 0o777 == 0o600
    assert not list(root.glob(".config.json.*.tmp"))


def test_update_read_only_requires_explicit_terminal_disable(tmp_path, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    before = config.read_bytes()
    assert cli(config, auth, state, "update", "project", "--access", "read_only") == 2
    assert "explicit --no-terminal" in capsys.readouterr().err
    assert config.read_bytes() == before
    assert cli(config, auth, state, "update", "project", "--access", "read_only", "--no-terminal") == 0
    assert read_config(config)["workspaces"][0]["terminal"] is False
    assert read_config(config)["workspaces"][0]["access"] == "read_only"


def test_update_can_explicitly_enable_terminal_for_read_write_workspace(tmp_path, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path, terminal=False)
    assert cli(config, auth, state, "update", "project", "--terminal") == 0
    capsys.readouterr()
    assert read_config(config)["workspaces"][0]["terminal"] is True
    assert read_config(config)["workspaces"][0]["access"] == "read_write"


def test_update_can_toggle_node_modules_exclusion_without_changing_access(tmp_path, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path, terminal=False)
    original = read_config(config)
    assert cli(config, auth, state, "update", "project", "--exclude-node-modules") == 0
    assert json.loads(capsys.readouterr().out)["workspaces"][0]["exclude_node_modules"] is True
    assert read_config(config)["workspaces"][0]["exclude_node_modules"] is True
    assert cli(config, auth, state, "update", "project", "--terminal") == 2
    assert read_config(config)["workspaces"][0]["terminal"] is False
    assert cli(config, auth, state, "update", "project", "--no-exclude-node-modules") == 0
    assert read_config(config) == original


def test_remove_last_workspace_is_refused_and_remove_existing_succeeds(tmp_path, capsys):
    _, config, auth, state, _, grants = private_runtime(tmp_path)
    original = config.read_bytes()
    assert cli(config, auth, state, "remove", "project") == 2
    assert "last workspace" in capsys.readouterr().err
    assert config.read_bytes() == original
    second = grants / "second"
    second.mkdir()
    assert cli(config, auth, state, "add", str(second), "--id", "second") == 0
    capsys.readouterr()
    assert cli(config, auth, state, "remove", "project") == 0
    assert [row["id"] for row in read_config(config)["workspaces"]] == ["second"]


@pytest.mark.parametrize("path_value", ["relative/project", "~/project"])
def test_add_refuses_relative_and_tilde_paths(tmp_path, capsys, path_value):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    assert cli(config, auth, state, "add", path_value, "--id", "unsafe") == 2
    assert "absolute canonical" in capsys.readouterr().err
    assert len(read_config(config)["workspaces"]) == 1


def test_canonical_root_validation_refuses_home_system_and_symlink_roots(tmp_path):
    with pytest.raises(ValueError):
        canonical_workspace_directory(Path("/"))
    with pytest.raises(ValueError):
        canonical_workspace_directory(Path.home())
    with pytest.raises(ValueError):
        canonical_workspace_directory("/System/Volumes/Data")
    target = tmp_path / "target"
    target.mkdir()
    alias = tmp_path / "alias"
    alias.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError):
        canonical_workspace_directory(alias)


def test_add_refuses_duplicate_ids_overlapping_paths_and_control_plane(tmp_path, capsys):
    root, config, auth, state, project, grants = private_runtime(tmp_path)
    nested = project / "nested"
    nested.mkdir()
    assert paths_overlap(project, nested)
    assert cli(config, auth, state, "add", str(nested), "--id", "nested") == 2
    assert "overlaps" in capsys.readouterr().err
    sibling = grants / "sibling"
    sibling.mkdir()
    assert cli(config, auth, state, "add", str(sibling), "--id", "project") == 2
    assert "already exists" in capsys.readouterr().err

    inside = state / "nested"
    inside.mkdir()
    assert cli(config, auth, state, "add", str(inside), "--id", "inside-state") == 2
    assert "safety validation" in capsys.readouterr().err
    # A grant that would contain the config, auth, state and runtime root is refused.
    assert cli(config, auth, state, "add", str(root), "--id", "control") == 2
    assert "safety validation" in capsys.readouterr().err
    assert len(read_config(config)["workspaces"]) == 1


def test_cli_rejects_symlink_config_before_creating_lock(tmp_path, capsys):
    root, config, auth, state, _, _ = private_runtime(tmp_path)
    link = root / "config-link.json"
    link.symlink_to(config)
    assert cli(link, auth, state, "list") == 2
    assert "canonical file" in capsys.readouterr().err
    assert not (root / ".config.lock").exists()


def test_config_growth_over_limit_is_refused_before_write(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, grants = private_runtime(tmp_path)
    before = config.read_bytes()
    reference = grants / "reference"
    reference.mkdir()
    monkeypatch.setattr(workspaces, "MAX_CONFIG_BYTES", len(before) + 8)
    assert cli(config, auth, state, "add", str(reference), "--id", "reference") == 2
    assert "size limit" in capsys.readouterr().err
    assert config.read_bytes() == before


def test_atomic_config_write_preserves_concurrent_in_place_change(tmp_path):
    _, config, _, _, _, _ = private_runtime(tmp_path)
    original = config.read_bytes()
    expected = workspaces._current_file_identity(config)
    config.write_bytes(original + b"\n")
    assert config.stat().st_ino == expected[1]
    with pytest.raises(workspaces.WorkspaceError, match="changed during"):
        workspaces._atomic_write(config, original, expected=expected)
    assert config.read_bytes() == original + b"\n"


def test_add_reload_persists_change_but_reports_no_running_service(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, grants = private_runtime(tmp_path)
    reference = grants / "reference"
    reference.mkdir()
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {})
    assert cli(config, auth, state, "add", str(reference), "--id", "reference", "--reload") == 0
    result = json.loads(capsys.readouterr().out)
    assert result["reload"] == "not_running"
    assert len(read_config(config)["workspaces"]) == 2


def test_reload_refuses_unknown_service_record_without_listener_probe(tmp_path, monkeypatch, capsys):
    root, config, auth, state, _, _ = private_runtime(tmp_path)
    record = root / workspaces.PROCESS_RECORD
    record.write_text(json.dumps({"service": "unknown", "http_pid": 7}))
    record.chmod(0o600)
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: pytest.fail("must fail before PID lookup"))
    assert cli(config, auth, state, "reload") == 2
    assert "unknown HTTP service" in capsys.readouterr().err


def test_listener_verification_requires_exact_process_uid_command_and_loopback(tmp_path, monkeypatch):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    monkeypatch.setattr(workspaces, "_read_process_record", lambda root: None)
    argv = workspaces._server_argv(context)
    expected = (os.getuid(), "Mon Nov 24 12:00:00 2026", " ".join(argv))
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {1234: {f"127.0.0.1:{port}"}})
    monkeypatch.setattr(workspaces, "_process_identity", lambda pid: expected)
    live = workspaces._check_listener(context)
    assert live.pid == 1234 and live.identity == expected

    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {1234: {f"0.0.0.0:{port}"}})
    with pytest.raises(workspaces.WorkspaceError, match="loopback"):
        workspaces._check_listener(context)

    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {1234: {f"127.0.0.1:{port}"}})
    monkeypatch.setattr(workspaces, "_process_identity", lambda pid: (os.getuid(), expected[1], "/unknown"))
    with pytest.raises(workspaces.WorkspaceError, match="unknown service"):
        workspaces._check_listener(context)


def launch_agent_output(label: str, argv: tuple[str, ...], *, pid: int | None = None,
                        state: str = "waiting") -> str:
    pid_line = f"\tpid = {pid}\n" if pid is not None else ""
    arguments = "".join(f"\t\t{argument}\n" for argument in argv)
    return (f"gui/{os.getuid()}/{label} = {{\n"
            f"\tstate = {state}\n{pid_line}"
            f"\tprogram = {argv[0]}\n"
            f"\targuments = {{\n{arguments}\t}}\n"
            f"}}\n")


def test_launch_agent_print_parser_reads_job_argv_and_idle_state(tmp_path):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    argv = workspaces._server_argv(context)
    job = workspaces._parse_launch_agent_job(
        launch_agent_output(workspaces.HTTP_LABEL, argv))
    assert job == workspaces.LaunchAgentJob(None, "waiting", argv[0], argv)


def test_launch_agent_reload_kickstarts_only_exact_job_pid_and_listener(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    old_pid, new_pid = 14567, 14570
    argv = workspaces._server_argv(context)
    old_job = workspaces.LaunchAgentJob(old_pid, "running", argv[0], argv)
    new_job = workspaces.LaunchAgentJob(new_pid, "running", argv[0], argv)
    jobs = iter((old_job, old_job, old_job, new_job))
    monkeypatch.setattr(workspaces, "_http_launch_agent_job", lambda: next(jobs))
    probes = iter((
        {old_pid: {f"127.0.0.1:{context.settings.port}"}},
        {old_pid: {f"127.0.0.1:{context.settings.port}"}},
        {old_pid: {f"127.0.0.1:{context.settings.port}"}},
        {new_pid: {f"127.0.0.1:{context.settings.port}"}},
    ))
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: next(probes))
    identities = {
        old_pid: (os.getuid(), "Mon Nov 24 12:00:00 2026", " ".join(argv)),
        new_pid: (os.getuid(), "Mon Nov 24 12:01:00 2026", " ".join(argv)),
    }
    monkeypatch.setattr(workspaces, "_process_identity", lambda checked_pid:
                        identities.get(checked_pid))
    calls = []

    def run(command, **kwargs):
        assert 15 < kwargs["timeout"] <= 25
        calls.append(command)
        return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(workspaces.subprocess, "run", run)
    assert cli(config, auth, state, "reload") == 0
    assert "HTTP service reloaded" in capsys.readouterr().out
    assert calls == [["/bin/launchctl", "kickstart", "-k",
                      f"gui/{os.getuid()}/{workspaces.HTTP_LABEL}"]]


def test_loaded_idle_launch_agent_kickstarts_and_waits_for_its_listener(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    pid = 14568
    argv = workspaces._server_argv(context)
    idle = workspaces.LaunchAgentJob(None, "waiting", argv[0], argv)
    running = workspaces.LaunchAgentJob(pid, "running", argv[0], argv)
    jobs = iter((idle, idle, running))
    monkeypatch.setattr(workspaces, "_http_launch_agent_job", lambda: next(jobs))
    probes = iter(({}, {}, {pid: {f"127.0.0.1:{context.settings.port}"}}))
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: next(probes))
    identity = (os.getuid(), "Mon Nov 24 12:00:00 2026", " ".join(argv))
    monkeypatch.setattr(workspaces, "_process_identity", lambda checked_pid: identity
                        if checked_pid == pid else None)
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return type("Result", (), {"returncode": 0, "stdout": "", "stderr": ""})()

    monkeypatch.setattr(workspaces.subprocess, "run", run)
    assert cli(config, auth, state, "reload") == 0
    assert "HTTP service reloaded" in capsys.readouterr().out
    assert len(calls) == 1 and calls[0][1:3] == ["kickstart", "-k"]


def test_launch_agent_refuses_pid_mismatch_without_kickstart(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    pid = 14569
    argv = workspaces._server_argv(context)
    job = workspaces.LaunchAgentJob(pid, "running", argv[0], argv)
    monkeypatch.setattr(workspaces, "_http_launch_agent_job", lambda: job)
    monkeypatch.setattr(workspaces, "_listener_pids",
                        lambda port: {pid + 1: {f"127.0.0.1:{port}"}})
    monkeypatch.setattr(workspaces, "_process_identity", lambda checked_pid:
                        (os.getuid(), "Mon Nov 24 12:00:00 2026", " ".join(argv)))
    monkeypatch.setattr(workspaces.subprocess, "run",
                        lambda *args, **kwargs: pytest.fail("unknown listener must not be signaled"))
    assert cli(config, auth, state, "reload") == 2
    assert "does not own its listener" in capsys.readouterr().err


def test_status_is_sanitized_json_and_reports_loaded_idle_launch_agent(tmp_path, monkeypatch, capsys):
    _, config, auth, state, project, _ = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    http_output = launch_agent_output(workspaces.HTTP_LABEL, workspaces._server_argv(context))
    monkeypatch.setattr(workspaces, "_launchctl_print", lambda label:
                        http_output if label == workspaces.HTTP_LABEL else "tunnel loaded")
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {})
    assert cli(config, auth, state, "status") == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result == {
        "ok": True,
        "command": "status",
        "workspaces": [{"id": "project", "path": str(project),
                        "access": "read_write", "terminal": True}],
        "http": {"mode": "launch_agent", "host": "127.0.0.1", "port": 18792,
                 "listening": False, "pid": None},
        "tunnel": {"label": workspaces.TUNNEL_LABEL, "loaded": True},
    }
    lowered = output.lower()
    assert all(secret not in lowered for secret in
               ("client_secret", "owner_sub", "signing_key", "storage_key", "token", "redirect_uri"))
    assert not (config.parent / ".config.lock").exists()


def test_launch_agent_reload_failure_does_not_overwrite_concurrent_config_edit(
        tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, grants = private_runtime(tmp_path)
    context = workspaces._context(config, auth, state)
    argv = workspaces._server_argv(context)
    idle = workspaces.LaunchAgentJob(None, "waiting", argv[0], argv)
    monkeypatch.setattr(workspaces, "_http_launch_agent_job", lambda: idle)
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {})
    reference = grants / "reference"
    reference.mkdir()

    def fail_after_external_edit(current_context):
        concurrent = read_config(config)
        concurrent["external_note"] = "preserve this concurrent edit"
        config.write_text(json.dumps(concurrent, indent=2) + "\n")
        config.chmod(0o600)
        raise workspaces.WorkspaceError("synthetic kickstart failure")

    monkeypatch.setattr(workspaces, "_kickstart_launch_agent", fail_after_external_edit)
    assert cli(config, auth, state, "add", str(reference), "--id", "reference", "--reload") == 2
    error = capsys.readouterr().err
    assert "changed concurrently" in error
    assert read_config(config)["external_note"] == "preserve this concurrent edit"


def test_status_reports_stopped_http_without_exposing_runtime_secrets(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    monkeypatch.setattr(workspaces, "_listener_pids", lambda port: {})
    assert cli(config, auth, state, "status") == 0
    result = json.loads(capsys.readouterr().out)
    assert result["http"] == {"mode": "stopped", "host": "127.0.0.1", "port": 18792,
                              "listening": False, "pid": None}
    assert result["tunnel"]["loaded"] is False
    assert not (config.parent / ".config.lock").exists()


def test_reload_restarts_a_live_synthetic_http_service(tmp_path, monkeypatch, capsys):
    root, config, auth, state, _, _ = private_runtime(tmp_path)
    auth_data = json.loads(auth.read_text())
    auth_data.update({
        "owner_sub": "synthetic-owner",
        "signing_key": secrets.token_urlsafe(48),
        "storage_key": "",
        "allowed_client_redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/synthetic"],
    })
    from cryptography.fernet import Fernet
    auth_data["storage_key"] = Fernet.generate_key().decode("ascii")
    auth.write_text(json.dumps(auth_data))
    auth.chmod(0o600)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    config_data = read_config(config)
    config_data["port"] = port
    config.write_text(json.dumps(config_data, indent=2) + "\n")
    config.chmod(0o600)
    context = workspaces._context(config, auth, state)
    spawned = []
    original_spawn = workspaces._spawn_server

    def track_spawn(current_context):
        process = original_spawn(current_context)
        spawned.append(process)
        return process

    monkeypatch.setattr(workspaces, "_spawn_server", track_spawn)
    try:
        first = track_spawn(context)
        workspaces._wait_for_server(context, first)
        workspaces._write_process_record(root, first.pid)
        assert cli(config, auth, state, "reload") == 0
        output = capsys.readouterr().out
        assert "HTTP service reloaded" in output
        assert len(spawned) == 2
        assert spawned[0].pid != spawned[1].pid
        record = json.loads((root / workspaces.PROCESS_RECORD).read_text())
        assert set(record) == {"auth_audit_enabled", "http_pid", "managed_tunnel_label", "started_at_utc"}
        assert record["http_pid"] == spawned[1].pid
        assert (root / workspaces.PROCESS_RECORD).stat().st_mode & 0o777 == 0o600
        live = workspaces._check_listener(context)
        assert live is not None and live.pid == spawned[1].pid
    finally:
        for process in spawned:
            if process.poll() is None:
                try:
                    os.kill(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except Exception:
                    try:
                        os.kill(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=2)
        (root / workspaces.PROCESS_RECORD).unlink(missing_ok=True)


def test_add_refuses_credential_paths_without_persisting(tmp_path, monkeypatch, capsys):
    _, config, auth, state, _, _ = private_runtime(tmp_path)
    home = tmp_path / "home"
    credential = home / ".config/gcloud"
    credential.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    original = config.read_bytes()
    assert cli(config, auth, state, "add", str(credential), "--id", "credentials") == 2
    assert "protected credential" in capsys.readouterr().err
    assert config.read_bytes() == original
