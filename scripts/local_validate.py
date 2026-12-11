#!/usr/bin/env python3
"""Freeze a non-editable runtime outside every grant, test it, then remove it.

Only development dependencies, synthetic probe files and a sanitized test report
are written. No public listener, SSH, DNS, launch agent or Gemini config changes.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", default="3.14", help="uv Python selector (default: 3.14)")
    parser.add_argument("--allow-download", action="store_true",
                        help="allow uv to download the locked runtime and dependencies; offline by default")
    args = parser.parse_args()

    project = Path(__file__).resolve().parents[1]
    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("uv is required; this script does not install global tools")
    reports = project / ".local" / "validation"
    reports.mkdir(mode=0o700, parents=True, exist_ok=True)
    report = reports / "junit.xml"
    with tempfile.TemporaryDirectory(prefix="gemini-web-mcp-validation-") as temporary:
        environment = dict(os.environ, UV_PROJECT_ENVIRONMENT=str(Path(temporary) / "venv"),
                           GEMINI_LOCAL_VALIDATION_PYTHON=args.python)
        sync = [uv, "sync", "--quiet", "--frozen", "--no-editable", "--extra", "test", "--python", args.python,
                "--reinstall-package", "gemini-local-mcp"]
        if not args.allow_download:
            sync.insert(3, "--offline")
        else:
            environment["GEMINI_LOCAL_VALIDATION_ALLOW_DOWNLOAD"] = "1"
        subprocess.run(sync,
                       cwd=project, env=environment, check=True)
        python = Path(temporary) / "venv/bin/python"
        installed = Path(subprocess.check_output([str(python), "-I", "-c",
                         "import pathlib,gemini_local_mcp;print(pathlib.Path(gemini_local_mcp.__file__).parent)"],
                         cwd=temporary, text=True).strip())
        package = project / "src/gemini_local_mcp"
        for source in sorted(package.rglob("*.py")):
            target = installed / source.relative_to(package)
            if hashlib.sha256(source.read_bytes()).digest() != hashlib.sha256(target.read_bytes()).digest():
                raise SystemExit("Frozen runtime differs from source; no validation result was accepted")
        result = subprocess.run([str(python), "-I", "-B", "-m", "pytest", "--import-mode=importlib", "-p", "no:cacheprovider", "-q",
                                 "--junitxml", str(report), str(project / "tests")], cwd=project,
                                env={**environment, "PYTHONDONTWRITEBYTECODE": "1"})
    tree = ET.parse(report)
    suites = list(tree.getroot().iter("testsuite"))
    counts = {key: sum(int(suite.get(key, 0)) for suite in suites) for key in ("tests", "failures", "errors", "skipped")}
    sources = [project / name for name in ("pyproject.toml", "uv.lock", "config.example.json", ".gitignore",
                                         "LICENSE", "README.md", "README.en.md", "AGENT_GUIDE.md",
                                         "AGENT_GUIDE.en.md")]
    sources += sorted((project / "docs").glob("*.md"))
    sources += sorted((project / "scripts").glob("*.py"))
    sources += sorted((project / "src").rglob("*.py")) + sorted((project / "tests").glob("test_*.py"))
    summary = {
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "exit_code": result.returncode,
        "counts": counts,
        "workspace_scope": "temporary synthetic fixtures",
        "transport": "local stdio launcher and loopback Streamable HTTP; MCP handshake",
        "auth": "synthetic signed identities; local Google metadata, PKCE and registration checks",
        "live_google_authorization_verified": False,
        "live_gemini_verified": False,
        "validation_installation_scope": "temporary runtimes only",
        "python_selector": args.python,
        "locked_dependency_downloads_allowed": args.allow_download,
        "public_endpoint_created": False,
        "temporary_runtime_removed": True,
        "native_stdio_capabilities": [
            "list_workspaces", "list_directory", "read_file", "write_file", "create_directory",
            "find_files", "search_text", "edit_file", "preview_edit_file", "delete_file", "inspect_notes", "read_files_batch",
        ],
        "native_terminal_available": False,
        "independent_http_terminal_limitations": ["network disabled", "posix_spawn disabled; some npm/Node subprocess workflows fail"],
        "source_sha256": {str(p.relative_to(project)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
    }
    (reports / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps({"report": str(reports / "summary.json"), **counts}, ensure_ascii=False))
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
