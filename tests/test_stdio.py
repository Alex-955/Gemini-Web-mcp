import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport
import pytest

from gemini_local_mcp.config import parse_settings
from gemini_local_mcp.server import create_mcp


async def test_installed_native_launcher_real_stdio_and_sandbox(tmp_path):
    """Exercise the exact one-command launcher without changing Gemini settings."""
    project = Path(__file__).parents[1]
    workspace = tmp_path / "approved"
    workspace.mkdir()
    (workspace / "readme.md").write_text("SYNTHETIC README")
    destination = tmp_path / "runtime with spaces"
    install_command = [sys.executable, "-I", "-B", str(project / "scripts/install_local.py"),
                       "--destination", str(destination), "--python",
                       os.environ.get("GEMINI_LOCAL_VALIDATION_PYTHON", sys._base_executable),
                       "--workspace", str(workspace), "--access", "read_write"]
    if os.environ.get("GEMINI_LOCAL_VALIDATION_ALLOW_DOWNLOAD") == "1":
        install_command.append("--allow-download")
    installed = subprocess.run(install_command, cwd=project,
                               capture_output=True, text=True, timeout=60)
    assert installed.returncode == 0, installed.stderr
    receipt = json.loads(installed.stdout)
    assert receipt["transport"] == "stdio"
    assert receipt["scope"] == [str(workspace)]
    assert receipt["gemini_configuration_modified"] is False
    assert stat.S_IMODE((destination / "config.json").stat().st_mode) == 0o600
    assert stat.S_IMODE(destination.stat().st_mode) == 0o700
    assert json.loads((destination / "config.json").read_text())["workspaces"][0]["terminal"] is False
    before = (destination / "config.json").read_bytes()
    repeated = subprocess.run(install_command, capture_output=True, text=True, timeout=10)
    assert repeated.returncode != 0
    assert (destination / "config.json").read_bytes() == before
    transport = StdioTransport(command=receipt["command"], args=[], cwd=str(tmp_path))
    relative = "probe"
    probe = workspace / relative
    probe.mkdir()
    async with Client(transport, mode="legacy", timeout=30) as client:
        assert client.initialize_result.server_info.name == "Gemini Web MCP"
        tools = await client.list_tools()
        assert {t.name for t in tools} == {
            "list_workspaces", "list_directory", "read_file", "write_file", "create_directory",
            "find_files", "search_text", "edit_file", "delete_file", "inspect_notes", "read_files_batch",
            "preview_edit_file",
        }
        scope = await client.call_tool("list_workspaces")
        assert [w["id"] for w in scope.data["workspaces"]] == ["demo-project"]
        assert scope.data["workspaces"][0]["terminal"] is False
        await client.call_tool("create_directory", {"workspace": "demo-project", "path": relative + "/src"})
        await client.call_tool("write_file", {"workspace": "demo-project", "path": relative + "/src/test.txt", "text": "synthetic stdio"})
        read = await client.call_tool("read_file", {"workspace": "demo-project", "path": relative + "/src/test.txt"})
        assert read.data["text"] == "synthetic stdio"
        listing = await client.call_tool("list_directory", {"workspace": "demo-project", "path": relative + "/src"})
        assert listing.data["entries"] == [{"name": "test.txt", "kind": "file"}]
        note = relative + "/review.md"
        await client.call_tool("write_file", {"workspace": "demo-project", "path": note, "text": "# Review\nBody\n"})
        notes = await client.call_tool("inspect_notes", {"workspace": "demo-project", "path": relative})
        assert [item["path"] for item in notes.data["notes"]] == [note]
        batch = await client.call_tool("read_files_batch", {
            "workspace": "demo-project", "paths": [note], "max_lines_per_file": 1,
        })
        assert batch.data["files"][0]["text"] == "# Review\n"
        file = relative + "/src/test.txt"
        found = await client.call_tool("find_files", {"workspace": "demo-project", "path": relative, "pattern": "*.txt"})
        assert found.data["matches"] == [{"path": file, "kind": "file"}]
        search = await client.call_tool("search_text", {"workspace": "demo-project", "path": relative, "query": "STDIO"})
        assert search.data["matches"] == [{"path": file, "line": 1, "text": "synthetic stdio"}]
        edited = await client.call_tool("edit_file", {"workspace": "demo-project", "path": file,
            "old_text": "stdio", "new_text": "updated", "expected_sha256": read.data["sha256"]})
        assert edited.data["replacements"] == 1
        assert Path(probe, "src/test.txt").read_text() == "synthetic updated"
        replacements = [{"old_text": "synthetic", "new_text": "sample"},
                        {"old_text": "updated", "new_text": "reviewed"}]
        preview = await client.call_tool("preview_edit_file", {
            "workspace": "demo-project", "path": file, "replacements": replacements,
        })
        assert preview.data["sha256"] == edited.data["sha256"]
        assert Path(probe, "src/test.txt").read_text() == "synthetic updated"
        edited = await client.call_tool("edit_file", {
            "workspace": "demo-project", "path": file, "replacements": replacements,
            "expected_sha256": preview.data["sha256"],
        })
        assert edited.data["replacements"] == 2 and edited.data["sha256"] == preview.data["result_sha256"]
        assert Path(probe, "src/test.txt").read_text() == "sample reviewed"
        deleted = await client.call_tool("delete_file", {"workspace": "demo-project", "path": file,
            "expected_sha256": edited.data["sha256"]})
        assert deleted.data == {"deleted": True}
        command = await client.call_tool("run_terminal", {"workspace": "demo-project", "argv": ["/usr/bin/true"]}, raise_on_error=False)
        assert command.is_error
        for workspace, path in [("demo-project", "../outside"), ("demo-project", ".env"), ("other", "anything")]:
            refused = await client.call_tool("read_file", {"workspace": workspace, "path": path}, raise_on_error=False)
            assert refused.is_error
        runtime_read = await client.call_tool("read_file", {"workspace": "demo-project", "path": str(destination / "config.json")}, raise_on_error=False)
        assert runtime_read.is_error

    blocked = Path(probe) / "blocked-by-client.txt"
    blocked.write_text("SYNTHETIC CLIENT-DENIED FILE")
    outer = '(version 1) (allow default) (deny network*) (deny file-read* (literal ' + json.dumps(str(blocked)) + '))'
    inner = '(version 1) (allow default) (deny network*) (deny file-read* (literal ' + json.dumps(str(Path(probe) / "another.txt")) + '))'
    nested = subprocess.run(["/usr/bin/sandbox-exec", "-p", outer, "/usr/bin/sandbox-exec", "-p", inner, "/usr/bin/true"],
                            capture_output=True, text=True, timeout=5)
    assert nested.returncode == 71 and "sandbox_apply" in nested.stderr
    client_sandbox = StdioTransport(command="/usr/bin/sandbox-exec", args=["-p", outer, receipt["command"]], cwd=str(tmp_path))
    async with Client(client_sandbox, mode="legacy", timeout=30) as client:
        # The very same outer policy rejects another sandbox, but pure file
        # operations need no new policy and retain the client's own denial.
        assert len(await client.list_tools()) == 12
        assert (await client.call_tool("read_file", {"workspace": "demo-project", "path": "readme.md"})).data["text"]
        assert (await client.call_tool("list_directory", {"workspace": "demo-project", "path": "."})).data["entries"]
        await client.call_tool("write_file", {"workspace": "demo-project", "path": relative + "/allowed.txt", "text": "SYNTHETIC ALLOWED"})
        refused = await client.call_tool("read_file", {"workspace": "demo-project", "path": relative + "/blocked-by-client.txt"}, raise_on_error=False)
        assert refused.is_error
    assert blocked.read_text() == "SYNTHETIC CLIENT-DENIED FILE"


def test_http_factory_still_refuses_no_authentication(tmp_path):
    settings = parse_settings({"host": "127.0.0.1", "port": 18792,
                               "public_url": "https://validation.example.invalid",
                               "workspaces": [{"id": "demo-project", "path": str(tmp_path),
                                                "access": "read_write", "terminal": False}]})
    with pytest.raises(ValueError, match="authentication"):
        create_mcp(settings, None, "owner")



def test_terminal_http_factory_requires_seatbelt_but_stdio_remains_file_only(tmp_path, monkeypatch):
    from gemini_local_mcp.server import create_stdio_mcp

    settings = parse_settings({"host": "127.0.0.1", "port": 18792,
                               "public_url": "https://mcp.example.invalid",
                               "workspaces": [{"id": "demo-project", "path": str(tmp_path),
                                                "access": "read_write", "terminal": True}]})
    with monkeypatch.context() as patch:
        patch.setattr(sys, "platform", "linux")
        with pytest.raises(RuntimeError, match="macOS Seatbelt"):
            create_mcp(settings, object(), "owner")
        assert create_stdio_mcp(settings).name == "Gemini Web MCP"
