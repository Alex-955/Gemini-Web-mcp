#!/usr/bin/env python3
"""Install a frozen native-client runtime. Never edits Gemini or shell settings.

The default installation is a new private directory outside the workspace.
Run only after the owner approves the destination and the workspace scope.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gemini_local_mcp.config import (SEATBELT_EXECUTABLE, canonical_workspace_directory,
                                    parse_settings, paths_overlap, require_macos_seatbelt)


def check_sandbox() -> None:
    require_macos_seatbelt()
    try:
        subprocess.run(
            [str(SEATBELT_EXECUTABLE), "-p", "(version 1) (allow default) (deny network*)", "/usr/bin/true"],
            check=True, capture_output=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("macOS Seatbelt could not start. Run the preflight from a local terminal.") from None


def install(project: Path, destination: Path, *, workspace: Path | None = None,
            workspace_id: str | None = None, access: str | None = None,
            public_url: str | None = None, python: str = "3.14",
            allow_download: bool = False, terminal: bool = False) -> dict:
    """Install a frozen stdio runtime; the two original positional arguments remain supported."""
    project = project.resolve(strict=True)
    if not destination.is_absolute() or destination != destination.resolve():
        raise ValueError("installation destination must be an absolute canonical path")
    if os.path.lexists(destination):
        raise FileExistsError("refusing to replace an existing runtime")

    example = json.loads((project / "config.example.json").read_text(encoding="utf-8"))
    if not isinstance(example, dict) or set(example) != {"host", "port", "public_url", "workspaces"}:
        raise ValueError("config.example.json has unexpected or missing fields")
    if not isinstance(example["workspaces"], list) or len(example["workspaces"]) != 1:
        raise ValueError("installer only grants one workspace")
    template = example["workspaces"][0]
    if not isinstance(template, dict) or set(template) != {"id", "path", "access", "terminal"}:
        raise ValueError("config.example.json has invalid workspace fields")

    grant = canonical_workspace_directory(project if workspace is None else workspace)
    # Keep the immutable package, its install location, and its single grant disjoint.
    for root in (project, grant):
        if paths_overlap(destination, root):
            raise ValueError("runtime must be separate from the project and granted workspace")

    effective_id = template["id"] if workspace_id is None else workspace_id
    effective_access = template["access"] if access is None else access
    effective_url = example["public_url"] if public_url is None else public_url
    if not isinstance(python, str) or not python.strip():
        raise ValueError("python must be a non-empty uv Python selector")

    config = {"host": "127.0.0.1", "port": example["port"], "public_url": effective_url,
              "workspaces": [{"id": effective_id, "path": str(grant), "access": effective_access,
                              "terminal": terminal}]}
    parse_settings(config)
    if terminal:
        require_macos_seatbelt()

    uv = shutil.which("uv")
    if uv is None:
        raise ValueError("uv is required; no global tool will be installed")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.mkdir(mode=0o700)
    runtime = destination / "runtime"
    environment = dict(os.environ, UV_PROJECT_ENVIRONMENT=str(runtime))
    # There is no auto-reload or dependency on mutable project source at launch.
    sync = [uv, "sync", "--quiet", "--frozen", "--no-editable", "--no-dev", "--python", python,
            "--reinstall-package", "gemini-local-mcp"]
    if not allow_download:
        sync.insert(3, "--offline")
    subprocess.run(sync, cwd=project, env=environment, check=True)
    python = runtime / "bin/python"
    installed = Path(subprocess.check_output([str(python), "-I", "-c",
                     "import pathlib,gemini_local_mcp;print(pathlib.Path(gemini_local_mcp.__file__).parent)"],
                     cwd=destination, text=True).strip())
    hashes = {}
    for source in sorted((project / "src/gemini_local_mcp").rglob("*.py")):
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        installed_source = installed / source.relative_to(project / "src/gemini_local_mcp")
        if hashlib.sha256(installed_source.read_bytes()).hexdigest() != digest:
            raise RuntimeError("installed runtime differs from reviewed source")
        hashes[str(source.relative_to(project / "src/gemini_local_mcp"))] = digest
    settings_path = destination / "config.json"
    with settings_path.open("x", encoding="utf-8") as target:
        json.dump(config, target, indent=2, ensure_ascii=False)
        target.write("\n")
    settings_path.chmod(0o600)
    subprocess.run([str(python), "-I", "-c",
                    "import sys;from pathlib import Path;from gemini_local_mcp.config import load_settings,require_external_control_plane;"
                    "p=Path(sys.argv[1]);s=load_settings(p);require_external_control_plane(s,p.parent)", str(settings_path)],
                   cwd=destination, check=True)
    launcher = destination / "launch"
    command = [str(python), "-I", "-m", "gemini_local_mcp.stdio", "--config", str(settings_path)]
    launcher.write_text("#!/bin/sh\nset -eu\nexec " + shlex.join(command) + "\n", encoding="utf-8")
    launcher.chmod(0o700)
    receipt = {"transport": "stdio", "command": str(launcher), "scope": [str(grant)],
               "source_sha256": hashes, "gemini_configuration_modified": False}
    receipt_path = destination / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n")
    receipt_path.chmod(0o600)
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=Path.home() / ".local/share/gemini-web-mcp/local")
    parser.add_argument("--workspace", type=Path, help="one existing canonical absolute project directory (default: this checkout)")
    parser.add_argument("--workspace-id", help="workspace identifier (default: config.example.json value)")
    parser.add_argument("--access", choices=("read_only", "read_write"),
                        help="file access for the one granted workspace (default: config.example.json value)")
    parser.add_argument("--public-url", help="HTTPS origin for the service configuration (default: config.example.json value)")
    parser.add_argument("--python", default="3.14", help="uv Python selector (default: 3.14)")
    parser.add_argument("--check-sandbox", action="store_true",
                        help="probe macOS Seatbelt and exit without installing")
    parser.add_argument("--allow-download", action="store_true",
                        help="allow uv to download the locked runtime and dependencies; offline by default")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.check_sandbox:
            check_sandbox()
            print("macOS Seatbelt preflight passed")
            return
        result = install(Path(__file__).resolve().parents[1], args.destination, workspace=args.workspace,
                         workspace_id=args.workspace_id, access=args.access, public_url=args.public_url,
                         python=args.python, allow_download=args.allow_download)
    except (ValueError, RuntimeError, FileExistsError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
