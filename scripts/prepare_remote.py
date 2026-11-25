#!/usr/bin/env python3
"""Prepare a private remote runtime and reviewable relay files; never deploy them."""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shlex
import stat
import subprocess
import sys
from urllib.parse import urlsplit

if __name__ == "__main__":
    checkout = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(checkout / "scripts"), str(checkout / "src")]

from install_local import check_sandbox, install
from gemini_local_mcp.config import canonical_workspace_directory, paths_overlap


DEFAULT_NGINX_BIN = "/usr/sbin/nginx"
DEFAULT_NGINX_SITE_DIR = "/etc/nginx/conf.d"
DEFAULT_CERTBOT_BIN = "/usr/bin/certbot"
DEFAULT_ACME_DIR = "/var/lib/gemini-mcp-acme"


def linux_path(value: str) -> str:
    """Validate a literal VPS path before embedding it in Nginx or cron."""
    if (not re.fullmatch(r"/(?:[a-zA-Z0-9_.-]+/)*[a-zA-Z0-9_.-]+", value)
            or any(part in {".", ".."} for part in value.split("/"))):
        raise ValueError("VPS paths must be canonical absolute Linux paths with no shell metacharacters")
    return value


def read_google_client(path: Path, origin: str) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_size > 32768):
            raise ValueError("Google client download must be a small, owned regular file")
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as source:
            client = json.load(source).get("web", {})
    finally:
        os.close(fd)
    if (not isinstance(client, dict) or not isinstance(client.get("client_id"), str)
            or not client["client_id"].endswith(".apps.googleusercontent.com")
            or not isinstance(client.get("client_secret"), str) or not client["client_secret"]
            or origin.rstrip("/") + "/auth/callback" not in client.get("redirect_uris", [])):
        raise ValueError("a Web OAuth client with the exact public /auth/callback URI is required")
    return {name: client[name] for name in ["client_id", "client_secret"]}


def new_private_json(path: Path, value: dict) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as target:
        json.dump(value, target, indent=2, ensure_ascii=False)
        target.write("\n")


def executable(path: Path, argv: list[str], *, extra_arguments: bool = False) -> None:
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o700)
    with os.fdopen(fd, "w", encoding="utf-8") as target:
        target.write("#!/bin/sh\nset -eu\nexec " + shlex.join(argv) + (' "$@"' if extra_arguments else "") + "\n")


def install_workspace_manager(destination: Path, runtime_python: Path, config: Path,
                              auth: Path, state: Path) -> Path:
    """Create the private local-only workspace administration wrapper."""
    wrapper = destination / "workspace"
    executable(wrapper, [str(runtime_python), "-I", "-m", "gemini_local_mcp.workspaces",
                         "--config", str(config), "--auth-file", str(auth),
                         "--state-directory", str(state)], extra_arguments=True)
    return wrapper


def http_server_arguments(destination: Path) -> list[str]:
    return [
        str(destination / "runtime/bin/python"), "-I", "-m", "gemini_local_mcp.server",
        "--config", str(destination / "config.json"), "--auth-file", str(destination / "auth.json"),
        "--state-directory", str(destination / "state"),
    ]


def launch_agent_settings(destination: Path, service: str) -> dict:
    if service not in {"http", "tunnel"}:
        raise ValueError("unknown remote MCP service")
    logs = destination / "logs"
    return {
        "Label": "local.gemini-web-mcp." + service,
        "ProgramArguments": (http_server_arguments(destination) if service == "http"
                             else [str(destination / "launch-tunnel")]),
        "WorkingDirectory": str(destination), "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 15, "ProcessType": "Background",
        "Umask": 0o077, "StandardOutPath": str(logs / (service + ".out.log")),
        "StandardErrorPath": "/dev/null" if service == "http" else str(logs / "tunnel.err.log"),
    }


def relay_files(hostname: str, relay_user: str, remote_port: int, *,
                nginx_bin: str = DEFAULT_NGINX_BIN, certbot_bin: str = DEFAULT_CERTBOT_BIN,
                acme_dir: str = DEFAULT_ACME_DIR) -> dict[str, str]:
    if (not re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", hostname)
            or not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", relay_user)
            or type(remote_port) is not int or not 1024 <= remote_port <= 65535):
        raise ValueError("invalid relay configuration")
    nginx = linux_path(nginx_bin)
    certbot = linux_path(certbot_bin)
    acme = linux_path(acme_dir)
    http = f"""server {{
    listen 80;
    server_name {hostname};
    access_log off;
    error_log /dev/null;
    location ^~ /.well-known/acme-challenge/ {{
        root {acme}/webroot;
        try_files $uri =404;
    }}
    location / {{ return 404; }}
}}
"""
    https = http + f"""server {{
    listen 443 ssl;
    server_name {hostname};
    ssl_certificate {acme}/config/live/{hostname}/fullchain.pem;
    ssl_certificate_key {acme}/config/live/{hostname}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    error_log /dev/null;
    client_max_body_size 2m;
    location / {{
        proxy_pass http://127.0.0.1:{remote_port};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_set_header Authorization $http_authorization;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 90s;
        proxy_send_timeout 90s;
        proxy_redirect off;
    }}
}}
"""
    ssh = f"""# Added only after approval. Applies solely to the new relay account.
Match User {relay_user}
    AuthenticationMethods publickey
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AllowTcpForwarding remote
    AllowStreamLocalForwarding no
    PermitTunnel no
    PermitListen 127.0.0.1:{remote_port}
    GatewayPorts no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTTY no
    PermitUserRC no
    MaxSessions 0
Match all
"""
    renewal = ("# Renew only the dedicated certificate and validate Nginx before reloading.\n"
               f"17 3,15 * * * root {certbot} renew --quiet --cert-name {hostname} "
               f"--config-dir {acme}/config --work-dir {acme}/work --logs-dir {acme}/logs "
               f"--deploy-hook '{nginx} -t && {nginx} -s reload'\n")
    return {"nginx-acme.conf": http, "nginx-https.conf": https, "90-gemini-relay.conf": ssh,
            "gemini-mcp-certbot.cron": renewal}


def prepare(project: Path, destination: Path, client_file: Path, *, workspace: Path,
            public_url: str, relay_host: str, relay_user: str = "gemini-relay", remote_port: int = 28792,
            workspace_id: str = "demo-project", access: str = "read_only", terminal: bool = False,
            python: str = "3.14", allow_download: bool = False, known_hosts: Path | None = None,
            nginx_bin: str = DEFAULT_NGINX_BIN, nginx_site_dir: str = DEFAULT_NGINX_SITE_DIR,
            certbot_bin: str = DEFAULT_CERTBOT_BIN, acme_dir: str = DEFAULT_ACME_DIR) -> dict:
    if access not in {"read_only", "read_write"}:
        raise ValueError("access must be read_only or read_write")
    if terminal and access == "read_only":
        raise ValueError("--terminal requires --access read_write")
    workspace = canonical_workspace_directory(workspace)
    origin = public_url.rstrip("/")
    hostname = urlsplit(origin).hostname or ""
    if origin != f"https://{hostname}":
        raise ValueError("public URL must be a canonical HTTPS origin on port 443")
    rendered = relay_files(hostname, relay_user, remote_port, nginx_bin=nginx_bin,
                           certbot_bin=certbot_bin, acme_dir=acme_dir)
    site_directory = linux_path(nginx_site_dir)
    relay_address = ipaddress.ip_address(relay_host)
    known_hosts = known_hosts if known_hosts is not None else Path.home() / ".ssh/known_hosts"
    if paths_overlap(client_file, workspace) or paths_overlap(known_hosts, workspace):
        raise ValueError("Google credentials and SSH host pins must stay outside the granted workspace")

    # Remote HTTP uses Seatbelt even for file-only grants. Check before reading credentials.
    check_sandbox()
    client = read_google_client(client_file, origin)
    known = subprocess.run(["/usr/bin/ssh-keygen", "-F", relay_host, "-f", str(known_hosts)],
                           capture_output=True, text=True, check=False)
    entries = [line for line in known.stdout.splitlines() if line and not line.startswith("#")]
    if not entries:
        raise ValueError("relay host key is not already verified; supply a verified --known-hosts file")
    receipt = install(project, destination, workspace=workspace, workspace_id=workspace_id,
                      access=access, terminal=terminal, public_url=origin, python=python,
                      allow_download=allow_download)
    runtime_python = destination / "runtime/bin/python"
    config = destination / "config.json"
    config_data = json.loads(config.read_text())
    auth = destination / "auth.json"
    state = destination / "state"
    state.mkdir(mode=0o700)
    new_private_json(auth, {**client, "owner_sub": "", "signing_key": secrets.token_urlsafe(48),
                           "storage_key": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
                           "allowed_client_redirect_uris": []})
    executable(destination / "launch-http", http_server_arguments(destination))
    executable(destination / "setup", [str(runtime_python), "-I", "-m", "gemini_local_mcp.bootstrap",
               "--config", str(config), "--auth-file", str(auth)], extra_arguments=True)
    install_workspace_manager(destination, runtime_python, config, auth, state)
    ssh_directory = destination / "ssh"
    ssh_directory.mkdir(mode=0o700)
    key = ssh_directory / "relay_ed25519"
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "gemini-mcp-relay", "-f", str(key)], check=True)
    pinned = ssh_directory / "known_hosts"
    pinned.write_text("\n".join(entries) + "\n")
    pinned.chmod(0o600)
    tunnel = ["/usr/bin/ssh", "-F", "/dev/null", "-N", "-T", "-i", str(key),
              "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
              "-o", "UserKnownHostsFile=" + str(pinned), "-o", "GlobalKnownHostsFile=/dev/null",
              "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3",
              "-o", "ConnectTimeout=10", "-R", f"127.0.0.1:{remote_port}:127.0.0.1:{config_data['port']}",
              relay_user + "@" + relay_host]
    executable(destination / "launch-tunnel", ["/usr/bin/caffeinate", "-i", str(runtime_python), "-I",
               "-m", "gemini_local_mcp.tunnel", "--", *tunnel[1:]])
    deploy = destination / "deploy"
    deploy.mkdir(mode=0o700)
    for name, content in rendered.items():
        (deploy / name).write_text(content)
    public_key = key.with_suffix(".pub").read_text().strip()
    (deploy / "authorized_keys").write_text('restrict,port-forwarding,permitlisten="127.0.0.1:' + str(remote_port)
                                          + '",command="/usr/bin/false" ' + public_key + "\n")
    logs = destination / "logs"
    logs.mkdir(mode=0o700)
    launch_agents = []
    for service in ["http", "tunnel"]:
        entry = launch_agent_settings(destination, service)
        label = entry["Label"]
        (deploy / (label + ".plist")).write_bytes(plistlib.dumps(entry))
        launch_agents.append(str(Path.home() / "Library/LaunchAgents" / (label + ".plist")))
    plan = {"public_url": origin, "mcp_url": origin + "/mcp", "relay_host": relay_host,
            "dns": {"type": "A" if relay_address.version == 4 else "AAAA", "name": hostname, "value": relay_host, "proxy": False},
            "new_public_ports": [], "existing_public_ports_reused": [22, 80, 443],
            "vps_loopback_listener": "127.0.0.1:" + str(remote_port),
            "vps_new_user": relay_user, "vps_sshd_dropin": "/etc/ssh/sshd_config.d/90-gemini-relay.conf",
            "vps_nginx_site": f"{site_directory}/{hostname}.conf",
            "vps_nginx_bin": nginx_bin, "vps_certbot_bin": certbot_bin,
            "certificate_directory": acme_dir, "local_runtime": str(destination),
            "vps_certificate_renewal": "/etc/cron.d/gemini-mcp-certbot",
            "local_launch_agents_proposed": launch_agents,
            "local_scope": [str(workspace)], "access": access, "terminal": terminal, "autostart_installed": False,
            "owner_bound": False, "gemini_callback_confirmed": False, "deployed": False,
            "requires_approval": ["DNS record", "new VPS relay account and restricted SSH configuration",
                                  "new nginx virtual host and safe reload", "ACME certificate and renewal configuration",
                                  "optional per-user background HTTP/tunnel launch agents, only after real OAuth verification"],
            "rollback": ["stop the dedicated local HTTP/tunnel processes", "remove only the added nginx site and safely reload",
                         "remove only the added SSH drop-in and relay account", "remove only the newly added DNS record"]}
    new_private_json(destination / "deployment-plan.json", plan)
    receipt.update({"transport": "remote-http-prepared", "command": str(destination / "launch-http"),
                    "owner_bound": False, "public_endpoint_created": False})
    (destination / "receipt.json").write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")
    return {"runtime": str(destination), "plan": str(destination / "deployment-plan.json"),
            "mcp_url": plan["mcp_url"], "owner_bound": False, "public_endpoint_created": False}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=Path.home() / ".local/share/gemini-web-mcp/remote")
    parser.add_argument("--google-client", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True, help="one canonical absolute project directory")
    parser.add_argument("--workspace-id", default="demo-project")
    parser.add_argument("--access", choices=("read_only", "read_write"), default="read_only")
    parser.add_argument("--public-url", required=True)
    parser.add_argument("--relay-host", required=True)
    parser.add_argument("--relay-user", default="gemini-relay")
    parser.add_argument("--remote-port", type=int, default=28792)
    parser.add_argument("--terminal", action="store_true", help="requires --access read_write")
    parser.add_argument("--known-hosts", type=Path, help="file holding the verified relay host key")
    parser.add_argument("--nginx-bin", default=DEFAULT_NGINX_BIN)
    parser.add_argument("--nginx-site-dir", default=DEFAULT_NGINX_SITE_DIR)
    parser.add_argument("--certbot-bin", default=DEFAULT_CERTBOT_BIN)
    parser.add_argument("--acme-dir", default=DEFAULT_ACME_DIR)
    parser.add_argument("--python", default="3.14")
    parser.add_argument("--allow-download", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    if args.terminal and args.access == "read_only":
        parser.error("--terminal requires --access read_write")
    try:
        print(json.dumps(prepare(Path(__file__).resolve().parents[1], args.destination, args.google_client,
                                workspace=args.workspace, public_url=args.public_url, relay_host=args.relay_host,
                                relay_user=args.relay_user, remote_port=args.remote_port, workspace_id=args.workspace_id,
                                access=args.access, terminal=args.terminal, python=args.python,
                                allow_download=args.allow_download, known_hosts=args.known_hosts,
                                nginx_bin=args.nginx_bin, nginx_site_dir=args.nginx_site_dir,
                                certbot_bin=args.certbot_bin, acme_dir=args.acme_dir), ensure_ascii=False))
    except (ValueError, RuntimeError, FileExistsError) as exc:
        parser.error(str(exc))
    except (OSError, subprocess.SubprocessError):
        raise SystemExit("Remote preparation stopped safely. No DNS, VPS, public ports or global settings were changed.") from None


if __name__ == "__main__":
    main()
