import importlib.util
import json
from pathlib import Path
import sys

import pytest


def prepare_module():
    scripts = Path(__file__).parents[1] / "scripts"
    for name in ["install_local", "prepare_remote"]:
        spec = importlib.util.spec_from_file_location(name, scripts / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules["prepare_remote"]


def test_remote_plan_only_uses_existing_public_ports_and_loopback_forwarding():
    module = prepare_module()
    files = module.relay_files("mcp.example.invalid", "gemini-relay", 28792)
    https = files["nginx-https.conf"]
    assert "listen 443 ssl" in https and "proxy_pass http://127.0.0.1:28792" in https
    assert "proxy_buffering off" in https and "access_log off" in https and "error_log /dev/null" in https
    assert "listen 28792" not in https
    ssh = files["90-gemini-relay.conf"]
    assert "AllowTcpForwarding remote" in ssh and "PermitListen 127.0.0.1:28792" in ssh
    assert "AllowStreamLocalForwarding no" in ssh and "PermitTunnel no" in ssh
    assert "MaxSessions 0" in ssh and "Match User gemini-relay" in ssh and "GatewayPorts no" in ssh
    for bad in ["example.com;evil", "example.com\nlisten 9999", "*.example.com"]:
        with pytest.raises(ValueError):
            module.relay_files(bad, "gemini-relay", 28792)


def test_google_download_validation_does_not_echo_or_modify_secret(tmp_path):
    module = prepare_module()
    path = tmp_path / "client.json"
    secret = "synthetic-secret-not-for-logs"
    raw = {"web": {"client_id": "synthetic.apps.googleusercontent.com", "client_secret": secret,
                   "redirect_uris": ["https://mcp.example.invalid/auth/callback"]}}
    path.write_text(json.dumps(raw))
    before = path.read_bytes()
    client = module.read_google_client(path, "https://mcp.example.invalid")
    assert client["client_secret"] == secret and path.read_bytes() == before
    with pytest.raises(ValueError) as error:
        module.read_google_client(path, "https://other.example.com")
    assert secret not in str(error.value)
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(OSError):
        module.read_google_client(link, "https://mcp.example.invalid")


def test_launchers_quote_paths_and_never_interpolate_shell_inputs(tmp_path):
    module = prepare_module()
    launcher = tmp_path / "launch"
    module.executable(launcher, ["/bin/echo", "a path with spaces", "$(unexpected)"], extra_arguments=True)
    text = launcher.read_text()
    assert "'a path with spaces'" in text and "'$(unexpected)'" in text
    assert text.endswith(' "$@"\n') and launcher.stat().st_mode & 0o777 == 0o700
    with pytest.raises(FileExistsError):
        module.executable(launcher, ["/bin/false"])


def test_workspace_manager_wrapper_uses_standard_private_cli_contract(tmp_path):
    module = prepare_module()
    destination = tmp_path / "remote runtime"
    destination.mkdir(mode=0o700)
    runtime_python = destination / "runtime/bin/python"
    config = destination / "config.json"
    auth = destination / "auth.json"
    state = destination / "state"
    wrapper = module.install_workspace_manager(destination, runtime_python, config, auth, state)
    assert wrapper == destination / "workspace"
    assert wrapper.stat().st_mode & 0o777 == 0o700
    contents = wrapper.read_text()
    assert "-I -m gemini_local_mcp.workspaces" in contents
    assert "--config '" + str(config) + "'" in contents
    assert "--auth-file '" + str(auth) + "'" in contents
    assert "--state-directory '" + str(state) + "'" in contents
    assert contents.endswith(' "$@"\n')


def test_http_launch_agent_executes_server_directly(tmp_path):
    module = prepare_module()
    entry = module.launch_agent_settings(tmp_path, "http")
    assert entry["ProgramArguments"] == [
        str(tmp_path / "runtime/bin/python"), "-I", "-m", "gemini_local_mcp.server",
        "--config", str(tmp_path / "config.json"), "--auth-file", str(tmp_path / "auth.json"),
        "--state-directory", str(tmp_path / "state"),
    ]
    assert entry["RunAtLoad"] is True and entry["StandardErrorPath"] == "/dev/null"
    assert module.launch_agent_settings(tmp_path, "tunnel")["ProgramArguments"] == [str(tmp_path / "launch-tunnel")]



def test_linux_relay_templates_use_overrides_and_reject_unsafe_paths():
    module = prepare_module()
    files = module.relay_files("mcp.example.invalid", "gemini-relay", 28792,
                               nginx_bin="/opt/nginx/bin/nginx", certbot_bin="/opt/acme/bin/certbot",
                               acme_dir="/srv/isolated/acme")
    assert "root /srv/isolated/acme/webroot;" in files["nginx-acme.conf"]
    assert "/srv/isolated/acme/config/live/mcp.example.invalid/fullchain.pem;" in files["nginx-https.conf"]
    renewal = files["gemini-mcp-certbot.cron"]
    assert "/opt/acme/bin/certbot renew --quiet --cert-name mcp.example.invalid" in renewal
    assert "/opt/nginx/bin/nginx -t && /opt/nginx/bin/nginx -s reload" in renewal
    for path in ["relative/bin", "/opt/../bin", "/with space", "/srv/acme;extra", "/opt//bin", "/opt/bin%"]:
        with pytest.raises(ValueError, match="canonical absolute Linux paths"):
            module.relay_files("mcp.example.invalid", "gemini-relay", 28792, acme_dir=path)


@pytest.mark.parametrize("args, message", [
    ([], "the following arguments are required: --workspace"),
    (["--workspace", "/absolute/path/to/approved-project", "--terminal"],
     "--terminal requires --access read_write"),
])
def test_cli_requires_explicit_workspace_and_write_access_for_terminal(tmp_path, monkeypatch, capsys, args, message):
    module = prepare_module()
    monkeypatch.setattr(module.os, "umask", lambda _: None)
    monkeypatch.setattr(module, "prepare", lambda *a, **kw: pytest.fail("must refuse before preparation"))
    monkeypatch.setattr(sys, "argv", ["prepare_remote.py", "--google-client", str(tmp_path / "client.json"),
        "--public-url", "https://mcp.example.invalid", "--relay-host", "192.0.2.10", *args])
    with pytest.raises(SystemExit) as stopped:
        module.main()
    assert stopped.value.code == 2
    assert message in capsys.readouterr().err


def test_prepare_requires_seatbelt_before_reading_credentials(tmp_path, monkeypatch):
    module = prepare_module()
    workspace = tmp_path / "approved"
    workspace.mkdir()
    pins = tmp_path / "verified-hosts"
    monkeypatch.setattr(module, "read_google_client", lambda *a: pytest.fail("must preflight before reading"))
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "linux")
        with pytest.raises(RuntimeError, match="macOS Seatbelt"):
            module.prepare(tmp_path, tmp_path / "runtime", tmp_path / "google.json", workspace=workspace,
                           public_url="https://mcp.example.invalid", relay_host="192.0.2.10", known_hosts=pins)
    assert not (tmp_path / "runtime").exists()


@pytest.mark.parametrize("permission, terminal", [(None, False), ("read_write", True)])
def test_prepare_propagates_workspace_policy_and_linux_site(tmp_path, monkeypatch, permission, terminal):
    from types import SimpleNamespace

    module = prepare_module()
    workspace = tmp_path / "approved"
    workspace.mkdir()
    runtime = tmp_path / "runtime"
    pins = tmp_path / "verified-hosts"
    observed = []

    def install(project, destination, **options):
        observed.append(options)
        destination.mkdir(mode=0o700)
        (destination / "config.json").write_text(json.dumps({"port": 18792}))
        (destination / "receipt.json").touch()
        return {}

    def ssh_keygen(argv, **options):
        if "-F" in argv:
            assert argv[-1] == str(pins)
            return SimpleNamespace(stdout="192.0.2.10 ssh-ed25519 SYNTHETIC-HOST-PIN\n")
        Path(argv[-1] + ".pub").write_text("ssh-ed25519 SYNTHETIC-RELAY-KEY\n")
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(module, "check_sandbox", lambda: None)
    monkeypatch.setattr(module, "read_google_client", lambda *a: {"client_id": "synthetic", "client_secret": "synthetic"})
    monkeypatch.setattr(module, "install", install)
    monkeypatch.setattr(module.subprocess, "run", ssh_keygen)
    options = {} if permission is None else {"access": permission}
    result = module.prepare(tmp_path, runtime, tmp_path / "client.json", workspace=workspace,
                            public_url="https://mcp.example.invalid", relay_host="192.0.2.10",
                            terminal=terminal, known_hosts=pins, nginx_site_dir="/opt/nginx/sites",
                            **options)
    assert observed[0]["workspace"] == workspace and observed[0]["workspace_id"] == "demo-project"
    assert observed[0]["access"] == (permission or "read_only")
    assert observed[0]["terminal"] is terminal
    plan = json.loads(Path(result["plan"]).read_text())
    assert plan["vps_nginx_site"] == "/opt/nginx/sites/mcp.example.invalid.conf"
    assert plan["access"] == observed[0]["access"] and plan["terminal"] is terminal
    assert result["public_endpoint_created"] is False
