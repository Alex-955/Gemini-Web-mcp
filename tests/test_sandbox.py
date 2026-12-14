import os
from pathlib import Path
import socket
import sys
import time

import pytest

from gemini_local_mcp.sandbox import SandboxUnavailable, run_command


pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS Seatbelt")


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    return root


def test_read_write_stdin_and_clean_environment(workspace, monkeypatch):
    monkeypatch.setenv("TEST_PERSONAL_DATA", "host-only")
    monkeypatch.setenv("ENV", str(workspace / "personal.rc"))
    (workspace / "personal.rc").write_text("touch used-rc")
    result = run_command(
        workspace, ["/bin/sh", "-c", 'cat > item; cat item; echo "${TEST_PERSONAL_DATA-}"'],
        input_text="example\n",
    )
    assert result["exit_code"] == 0
    assert result["stdout"] == "example\n\n"
    assert (workspace / "item").read_text() == "example\n"
    assert not (workspace / "used-rc").exists()
    assert not list(workspace.glob(".gemini-run-*"))


def test_denies_host_files_directly_and_through_symlinks(workspace):
    sentinel = workspace.parent / "private-synthetic"
    sentinel.write_text("outside-workspace")
    (workspace / "external-link").symlink_to(sentinel)
    for path in (sentinel, workspace / "external-link"):
        for script in ('cat "$1"', 'echo changed > "$1"'):
            res = run_command(workspace, ["/bin/sh", "-c", script, "sh", str(path)])
            assert res["exit_code"] != 0
            assert "outside-workspace" not in res["stdout"]
    assert sentinel.read_text() == "outside-workspace"


def test_hardlink_denial_and_preexisting_links(workspace):
    sentinel = workspace.parent / "private-synthetic"
    sentinel.write_text("outside")
    assert run_command(workspace, ["/bin/ln", str(sentinel), "alias"])["exit_code"] != 0
    (workspace / "own").write_text("own")
    assert run_command(workspace, ["/bin/ln", "own", "alias"])["exit_code"] != 0
    os.link(sentinel, workspace / "existing")
    with pytest.raises(SandboxUnavailable, match="hardlinked"):
        run_command(workspace, ["/bin/cat", "existing"])


def test_denies_protected_files_and_rename(workspace):
    protected = workspace / "folder" / "control"
    protected.mkdir(parents=True)
    (protected / "keep").write_text("control")
    for name in (".env.local", ".ENV.Test"):
        (workspace / name).write_text("secret")
    git = workspace / ".git"
    git.mkdir()
    (git / "config").write_text("git-secret")
    (workspace / "alias").symlink_to(protected / "keep")
    for name in (".env.local", ".ENV.Test", ".git/config", "folder/control/keep", "alias"):
        res = run_command(workspace, ["/bin/cat", name], protected_paths=(protected,))
        assert res["exit_code"] != 0
        assert res["stdout"] == ""
    assert run_command(workspace, ["/bin/mv", "folder", "moved"],
                       protected_paths=(protected,))["exit_code"] != 0
    for directory in (workspace, protected.parent):
        assert run_command(workspace, ["/bin/chmod", "000", str(directory)],
                           protected_paths=(protected,))["exit_code"] != 0
    assert (protected / "keep").read_text() == "control"


def test_node_and_child_network_restriction(workspace):
    node = Path("/opt/homebrew/bin/node")
    if not node.is_file():
        pytest.skip("Homebrew node unavailable")
    assert run_command(workspace, [str(node), "-p", "20+22"])["stdout"] == "42\n"
    # Bind a real listening socket. Verify denial even when a local peer exists.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = str(listener.getsockname()[1])
        js = "let s=require('node:net').connect(+process.argv[1],'127.0.0.1');" \
             "s.on('connect',()=>process.exit(9));s.on('error',e=>console.log(e.code))"
        res = run_command(workspace, ["/bin/sh", "-c", '"$1" -e "$2" "$3"; echo done',
                                      "sh", str(node), js, port])
    assert res["exit_code"] == 0
    assert res["stdout"] == "EPERM\ndone\n"


def test_timeout_and_output_budget(workspace):
    res = run_command(workspace, ["/bin/sh", "-c", "echo -n abcde; echo -n fghij >&2"],
                      max_output_bytes=5)
    assert res["truncated"]
    assert len(res["stdout"].encode()) + len(res["stderr"].encode()) == 5
    start = time.monotonic()
    res = run_command(workspace, ["/bin/sh", "-c", "sleep 3; echo late > late"],
                      timeout_seconds=1)
    assert res["timed_out"]
    assert time.monotonic() - start < 3
    assert not (workspace / "late").exists()


def test_python_runtime_and_deny_session_changes(workspace):
    code = "import os; pid=os.fork();\nif pid == 0:\n" \
           " try: os.setsid()\n except PermissionError: os._exit(0)\n os._exit(1)\n" \
           "raise SystemExit(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]))"
    assert run_command(workspace, [sys.executable, "-I", "-c", code])["exit_code"] == 0


def test_scratch_cleanup_uses_workspace_protection(workspace):
    out = run_command(workspace, ["/bin/sh", "-c", 'echo temp > "$TMPDIR/file"; ' \
                                  'mv "$TMPDIR" moved 2>/dev/null && exit 9; exit 0'])
    assert out["exit_code"] == 0
    assert not (workspace / "moved").exists()
    assert not list(workspace.glob(".gemini-run-*"))
    # A protected subtree moved with its parent must retain protection during
    # trusted cleanup. Leave it recoverable if its contents prevent removal.
    control = workspace / "original" / ".git"
    control.mkdir(parents=True)
    (control / "keep").write_text("synthetic")
    with pytest.raises(SandboxUnavailable, match="scratch cleanup"):
        run_command(workspace, ["/bin/sh", "-c", 'mv original "$TMPDIR/sub"'])
    assert next(workspace.glob(".gemini-run-*/sub/.git/keep")).read_text() == "synthetic"


def test_wrapper_argument_and_nested_root_lock(workspace):
    import fcntl

    with pytest.raises(ValueError):
        run_command(workspace, ["-p"])
    fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        with pytest.raises(SandboxUnavailable, match="active command"):
            run_command(workspace, ["/usr/bin/true"])
    finally:
        os.close(fd)


def test_deadline_interrupts_preflight_before_launch(workspace, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from gemini_local_mcp import sandbox

    for i in range(4):
        (workspace / str(i)).touch()
    elapsed = 0.0
    visited = 0
    original_scandir = os.scandir

    @contextmanager
    def slow_scandir(directory):
        with original_scandir(directory) as entries:
            def delayed_entries():
                nonlocal elapsed, visited
                for entry in entries:
                    visited += 1
                    elapsed += 0.6
                    yield entry

            yield delayed_entries()

    monkeypatch.setattr(sandbox, "time", SimpleNamespace(monotonic=lambda: elapsed))
    monkeypatch.setattr(os, "scandir", slow_scandir)
    with pytest.raises(SandboxUnavailable, match="preflight exceeded the command deadline"):
        run_command(workspace, ["/usr/bin/touch", "launched"], timeout_seconds=1)
    assert visited == 2
    assert not (workspace / "launched").exists()


def test_preflight_entry_cap_counts_hidden_names(workspace, monkeypatch):
    from gemini_local_mcp import sandbox

    monkeypatch.setattr(sandbox, "MAX_PREFLIGHT_ENTRIES", 2)
    for i in range(3):
        (workspace / f".env.{i}").touch()
    with pytest.raises(SandboxUnavailable, match="2 entry limit"):
        run_command(workspace, ["/usr/bin/touch", "launched"])
    assert not (workspace / "launched").exists()


def test_node_modules_exclusion_cannot_launch_arbitrary_commands(workspace):
    with pytest.raises(SandboxUnavailable, match="fixed file worker"):
        run_command(workspace, ["/usr/bin/touch", "new.txt"], exclude_node_modules=True)
    assert not (workspace / "new.txt").exists()


def test_execution_uses_only_budget_remaining_after_profile(workspace, monkeypatch):
    from types import SimpleNamespace
    from gemini_local_mcp import sandbox

    elapsed = 0.0
    original_profile = sandbox._profile

    def expensive_profile(*args):
        nonlocal elapsed
        result = original_profile(*args)
        elapsed += 0.8
        return result

    monkeypatch.setattr(sandbox, "time", SimpleNamespace(monotonic=lambda: time.monotonic() + elapsed))
    monkeypatch.setattr(sandbox, "_profile", expensive_profile)
    # Starting a new one-second execution timer here would let the write finish.
    result = run_command(workspace, ["/bin/sh", "-c", "sleep 0.6; touch finished"],
                         timeout_seconds=1)
    assert result["timed_out"]
    assert not (workspace / "finished").exists()
