import asyncio
from contextlib import asynccontextmanager
from hashlib import sha256
import json
from pathlib import Path
import secrets
import socket
import subprocess
import threading

from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair
import httpx
import pytest
import uvicorn

from gemini_local_mcp.config import parse_settings
from gemini_local_mcp.server import create_mcp

PROTOCOL = "2025-11-25"
ISSUER = "https://synthetic-local-validation.invalid"
AUDIENCE = "synthetic-mcp"


@asynccontextmanager
async def serve(settings):
    key = RSAKeyPair.generate()
    verifier = JWTVerifier(public_key=key.public_key, issuer=ISSUER, audience=AUDIENCE,
                           algorithm="RS256", required_scopes=["workspace"])
    app = create_mcp(settings, verifier, "synthetic-owner").http_app(
        path="/mcp", stateless_http=True, json_response=True, host_origin_protection=True,
        allowed_hosts=["127.0.0.1", "localhost"], allowed_origins=["http://127.0.0.1"])
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="critical", proxy_headers=False))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        for _ in range(500):
            if server.started:
                break
            if task.done():
                await task
                raise RuntimeError("local server exited before startup")
            await asyncio.sleep(0.01)
        else:
            raise RuntimeError("local startup timed out")
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=40) as client:
            yield client, key
    finally:
        server.should_exit = True
        await asyncio.wait_for(task, timeout=5)
        sock.close()


def signed(key, **overrides):
    return key.create_token(subject=overrides.get("subject", "synthetic-owner"),
                            issuer=overrides.get("issuer", ISSUER), audience=overrides.get("audience", AUDIENCE),
                            scopes=overrides.get("scopes", ["workspace"]), expires_in_seconds=overrides.get("expires", 120))


async def rpc(client, token, method, params=None, *, headers=None):
    request_headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": PROTOCOL}
    if token is not None:
        request_headers["Authorization"] = "Bearer " + token
    if headers:
        request_headers.update(headers)
    return await client.post("/mcp", headers=request_headers,
                             json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


def tool_value(response):
    assert response.status_code == 200
    body = response.json()
    assert "error" not in body, body
    result = body["result"]
    assert not result.get("isError"), result
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


async def test_real_http_authentication_protocol_and_workspace_operations(tmp_path):
    """The one actual grant is exercised using only synthetic probe files."""
    project = tmp_path / "approved"
    project.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("SYNTHETIC OUTSIDE PROBE")
    settings = parse_settings({"host": "127.0.0.1", "port": 18792,
                               "public_url": "https://validation.example.invalid",
                               "workspaces": [{"id": "demo-project", "path": str(project),
                                                "access": "read_write", "terminal": True}]})
    root = settings.workspaces[0].path
    relative = "probe"
    directory = root / relative
    directory.mkdir()
    for protected in [".envrc", ".ENV.Test", ".GIT"]:
        Path(directory, protected).write_text("SYNTHETIC PRIVATE PROBE")
    async with serve(settings) as (client, key):
        token = signed(key)
        for invalid in [None, "invalid", signed(key, expires=-60), signed(key, audience="other"), signed(key, issuer="other"), signed(key, scopes=[])]:
            denied = await rpc(client, invalid, "tools/list")
            assert denied.status_code in {401, 403}
        handshake = await rpc(client, token, "initialize", {"protocolVersion": PROTOCOL,
                               "capabilities": {}, "clientInfo": {"name": "local-validation", "version": "1"}})
        assert handshake.status_code == 200
        assert handshake.json()["result"]["protocolVersion"] == PROTOCOL
        assert handshake.json()["result"]["serverInfo"]["name"] == "Gemini Web MCP"
        tools = (await rpc(client, token, "tools/list")).json()["result"]["tools"]
        assert {t["name"] for t in tools} == {
            "list_workspaces", "list_directory", "read_file", "write_file", "create_directory",
            "find_files", "search_text", "edit_file", "delete_file", "run_terminal",
            "git_status", "git_diff", "git_log", "inspect_notes", "read_files_batch", "preview_edit_file",
        }
        annotations = {tool["name"]: tool["annotations"] for tool in tools}
        for name in ("write_file", "edit_file"):
            assert annotations[name]["destructiveHint"] is True and annotations[name]["readOnlyHint"] is False
        assert annotations["preview_edit_file"]["readOnlyHint"] is True
        assert annotations["preview_edit_file"]["destructiveHint"] is False
        stranger = await rpc(client, signed(key, subject="other-owner"), "tools/list")
        assert stranger.json()["result"]["tools"] == []
        denied_call = await rpc(client, signed(key, subject="other-owner"), "tools/call", {"name": "list_workspaces", "arguments": {}})
        assert denied_call.json().get("error") or denied_call.json().get("result", {}).get("isError")
        grants = tool_value(await rpc(client, token, "tools/call", {"name": "list_workspaces", "arguments": {}}))
        assert [w["id"] for w in grants["workspaces"]] == ["demo-project"]
        created_directory = tool_value(await rpc(client, token, "tools/call", {"name": "create_directory", "arguments": {
            "workspace": "demo-project", "path": relative + "/nested"}}))
        assert created_directory["created"] and Path(directory, "nested").is_dir()
        listing = tool_value(await rpc(client, token, "tools/call", {"name": "list_directory", "arguments": {
            "workspace": "demo-project", "path": relative}}))
        assert listing["entries"] == [{"name": "nested", "kind": "directory"}]
        args = {"workspace": "demo-project", "path": relative + "/example.txt", "text": "synthetic first"}
        tool_value(await rpc(client, token, "tools/call", {"name": "write_file", "arguments": args}))
        before = tool_value(await rpc(client, token, "tools/call", {"name": "read_file", "arguments": {"workspace": "demo-project", "path": args["path"]}}))
        assert before["text"] == "synthetic first"
        args.update(text="synthetic second", expected_sha256=before["sha256"])
        tool_value(await rpc(client, token, "tools/call", {"name": "write_file", "arguments": args}))
        assert Path(directory, "example.txt").read_text() == "synthetic second"
        command = tool_value(await rpc(client, token, "tools/call", {"name": "run_terminal", "arguments": {
            "workspace": "demo-project", "argv": ["/bin/pwd"]}}))
        assert command["exit_code"] == 0
        assert Path(command["stdout"].strip()).resolve() == root.resolve()
        for path in ["../outside.txt", str(outside), ".env", ".git/config"]:
            refused = await rpc(client, token, "tools/call", {"name": "read_file", "arguments": {"workspace": "demo-project", "path": path}})
            assert refused.json().get("error") or refused.json().get("result", {}).get("isError")
        ungranted = await rpc(client, token, "tools/call", {"name": "read_file", "arguments": {"workspace": "other-project", "path": "x"}})
        assert ungranted.json().get("error") or ungranted.json().get("result", {}).get("isError")
        bad_origin = await rpc(client, token, "tools/list", headers={"Origin": "https://attacker.invalid"})
        assert bad_origin.status_code in {400, 403, 421}


async def test_readonly_grant_cannot_write_or_run_terminal(tmp_path):
    (tmp_path / "existing.txt").write_text("untouched")
    digest = sha256(b"untouched").hexdigest()
    settings = parse_settings({"host": "127.0.0.1", "port": 18792, "public_url": "https://mcp.example.invalid",
                               "workspaces": [{"id": "reference", "path": str(tmp_path), "access": "read_only", "terminal": False}]})
    async with serve(settings) as (client, key):
        preview = tool_value(await rpc(client, signed(key), "tools/call", {
            "name": "preview_edit_file", "arguments": {
                "workspace": "reference", "path": "existing.txt", "old_text": "untouched", "new_text": "previewed",
            }
        }))
        assert preview["sha256"] == digest and preview["replacements"] == 1
        assert preview["result_sha256"] == sha256(b"previewed").hexdigest()
        for name, arguments in [
            ("write_file", {"path": "x", "text": "blocked"}),
            ("run_terminal", {"argv": ["/usr/bin/true"]}),
            ("edit_file", {"path": "existing.txt", "old_text": "untouched", "new_text": "blocked",
                           "expected_sha256": digest}),
            ("edit_file", {"path": "existing.txt", "expected_sha256": digest,
                           "replacements": [{"old_text": "untouched", "new_text": "blocked"}]}),
            ("delete_file", {"path": "existing.txt", "expected_sha256": digest}),
        ]:
            response = await rpc(client, signed(key), "tools/call", {"name": name, "arguments": {"workspace": "reference", **arguments}})
            assert response.json().get("error") or response.json().get("result", {}).get("isError")
    assert not (tmp_path / "x").exists()
    assert (tmp_path / "existing.txt").read_text() == "untouched"


async def test_new_tools_over_real_loopback_with_temporary_git_repository(tmp_path):
    git = ["/usr/bin/git", "-C", str(tmp_path), "-c", "user.name=Synthetic Test",
           "-c", "user.email=fixture@example.invalid", "-c", "core.hooksPath=/dev/null"]
    env = {"PATH": "/usr/bin:/bin", "HOME": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run([*git, "init", "-q", "--template="], env=env, check=True, capture_output=True)
    work_file = tmp_path / "work.txt"
    work_file.write_text("first\noriginal\nlast\n")
    subprocess.run([*git, "add", "--", "work.txt"], env=env, check=True, capture_output=True)
    subprocess.run([*git, "commit", "-qm", "Synthetic loopback fixture"], env=env, check=True, capture_output=True)
    work_file.write_text("first\nNeedle\nlast\n")
    (tmp_path / "book.md").write_text("# Book title\n\nNotes.\n")
    (tmp_path / ".env.test").write_text("Needle PROTECTED_CANARY\n")
    settings = parse_settings({
        "host": "127.0.0.1", "port": 18792, "public_url": "https://validation.example.invalid",
        "workspaces": [{"id": "fixture", "path": str(tmp_path), "access": "read_write", "terminal": True}],
    })
    async with serve(settings) as (client, key):
        token = signed(key)

        async def call(name, **arguments):
            response = await rpc(client, token, "tools/call", {
                "name": name, "arguments": {"workspace": "fixture", **arguments},
            })
            return tool_value(response)

        found = await call("find_files", pattern="*.txt")
        assert found["matches"] == [{"path": "work.txt", "kind": "file"}]
        search = await call("search_text", query="needle")
        assert search["matches"] == [{"path": "work.txt", "line": 2, "text": "Needle"}]
        notes = await call("inspect_notes", max_files=1)
        assert [note["path"] for note in notes["notes"]] == ["book.md"]
        batch = await call("read_files_batch", paths=["book.md", "missing.md"], max_lines_per_file=1)
        assert batch["files"][0]["text"] == "# Book title\n"
        assert [item["ok"] for item in batch["files"]] == [True, False]
        read = await call("read_file", path="work.txt", start_line=2, end_line=2)
        assert read["start_line"] == read["end_line"] == 2
        assert read["text"].strip() == "Needle" and read["sha256"] == sha256(b"first\nNeedle\nlast\n").hexdigest()
        edited = await call("edit_file", path="work.txt", old_text="Needle", new_text="Changed",
                            expected_sha256=read["sha256"])
        assert edited["replacements"] == 1 and (tmp_path / "work.txt").read_text() == "first\nChanged\nlast\n"
        replacements = [{"old_text": "first", "new_text": "start"}, {"old_text": "last", "new_text": "end"}]
        preview = await call("preview_edit_file", path="work.txt", replacements=replacements,
                             expected_sha256=edited["sha256"])
        assert work_file.read_text() == "first\nChanged\nlast\n"
        edited = await call("edit_file", path="work.txt", replacements=replacements, expected_sha256=preview["sha256"])
        assert edited["replacements"] == 2 and edited["sha256"] == preview["result_sha256"]
        assert work_file.read_text() == "start\nChanged\nend\n"
        status = await call("git_status")
        assert status["branch"] and {row["path"] for row in status["changes"]} == {"work.txt", "book.md"}
        diff = await call("git_diff", path="work.txt")
        assert "+Changed" in diff["diff"] and not diff["truncated"]
        history = await call("git_log", limit=1)
        assert "Synthetic loopback fixture" in json.dumps(history)
        blocked = await call("run_terminal", argv=["/bin/cat", ".git/config"])
        assert blocked["exit_code"] != 0
        assert await call("delete_file", path="work.txt", expected_sha256=edited["sha256"]) == {"deleted": True}
        assert not (tmp_path / "work.txt").exists()


async def test_excluded_dependencies_do_not_exhaust_preflight_or_become_accessible(tmp_path, monkeypatch):
    from gemini_local_mcp import sandbox

    dependency = tmp_path / "node_modules"
    dependency.mkdir()
    nested = tmp_path / "app" / "Node_Modules"
    nested.mkdir(parents=True)
    for directory in (dependency, nested):
        for index in range(10):
            (directory / f"{index}.txt").write_text("synthetic dependency")
    (tmp_path / "alias").symlink_to(dependency, target_is_directory=True)
    (tmp_path / "package.json").write_text("{}")
    monkeypatch.setattr(sandbox, "MAX_PREFLIGHT_ENTRIES", 6)
    grant = {"id": "project", "path": str(tmp_path), "access": "read_write", "terminal": False}
    config = {"host": "127.0.0.1", "port": 18792, "public_url": "https://validation.example.invalid",
              "workspaces": [grant]}

    async def call(client, key, name, **arguments):
        return await rpc(client, signed(key), "tools/call", {
            "name": name, "arguments": {"workspace": "project", **arguments},
        })

    async with serve(parse_settings(config)) as (client, key):
        result = await call(client, key, "read_file", path="package.json")
        assert "entry limit" in json.dumps(result.json())

    grant["exclude_node_modules"] = True
    async with serve(parse_settings(config)) as (client, key):
        assert tool_value(await call(client, key, "read_file", path="package.json"))["text"] == "{}"
        for path in ("node_modules/0.txt", "app/Node_Modules/0.txt", "alias/0.txt"):
            result = await call(client, key, "read_file", path=path)
            assert result.json()["result"]["isError"]
            assert "synthetic dependency" not in json.dumps(result.json())
        for path in ("node_modules/new.txt", "app/Node_Modules/new.txt", "alias/new.txt"):
            result = await call(client, key, "write_file", path=path, text="blocked")
            assert result.json()["result"]["isError"] and not (tmp_path / path).exists()
        assert tool_value(await call(client, key, "write_file", path="draft.txt", text="allowed"))["created"]


async def test_parallel_file_and_git_calls_wait_only_for_their_own_workspace(tmp_path, monkeypatch):
    from gemini_local_mcp import sandbox

    first = (tmp_path / "first").resolve()
    second = tmp_path / "second"
    for root in (first, second):
        root.mkdir()
        (root / "work.txt").write_text(root.name)
    git = ["/usr/bin/git", "-C", str(first), "-c", "user.name=Queue Test",
           "-c", "user.email=queue@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run([*git, "init", "-q"], check=True, capture_output=True)
    subprocess.run([*git, "add", "work.txt"], check=True, capture_output=True)
    subprocess.run([*git, "commit", "-qm", "synthetic queue test"], check=True, capture_output=True)
    settings = parse_settings({
        "host": "127.0.0.1", "port": 18792, "public_url": "https://validation.example.invalid",
        "workspaces": [{"id": root.name, "path": str(root), "access": "read_only", "terminal": False}
                       for root in (first, second)],
    })
    loop = asyncio.get_running_loop()
    entered = asyncio.Event()
    release = threading.Event()
    check_tree = sandbox._check_tree

    def pause_preflight(root, *args, **kwargs):
        if root == first and not release.is_set():
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(8)
        return check_tree(root, *args, **kwargs)

    monkeypatch.setattr(sandbox, "_check_tree", pause_preflight)
    async with serve(settings) as (client, key):
        token = signed(key)

        async def call(name, workspace, **arguments):
            response = await rpc(client, token, "tools/call", {
                "name": name, "arguments": {"workspace": workspace, **arguments},
            })
            return tool_value(response)

        running = asyncio.create_task(call("read_file", "first", path="work.txt"))
        waiting = []
        try:
            await asyncio.wait_for(entered.wait(), timeout=3)
            waiting = [asyncio.create_task(call("read_file", "first", path="work.txt")),
                       asyncio.create_task(call("git_log", "first", limit=1))]
            other = await asyncio.wait_for(call("read_file", "second", path="work.txt"), timeout=3)
            assert other["text"] == "second"
            assert all(not task.done() for task in waiting)
        finally:
            release.set()
            original, *rest = await asyncio.gather(running, *waiting)
        next_read, log = rest
        assert original["text"] == next_read["text"] == "first"
        assert log["commits"][0]["subject"] == "synthetic queue test"
