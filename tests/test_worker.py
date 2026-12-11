import hashlib
import os

import pytest

from gemini_local_mcp.worker import MAX_FILE_BYTES, operate


def test_create_read_guarded_update(tmp_path):
    assert operate(tmp_path, {"action": "mkdir", "path": "src"}) == {"created": True}
    created = operate(tmp_path, {"action": "write", "path": "src/example.txt", "text": "first"})
    assert created["created"]
    before = operate(tmp_path, {"action": "read", "path": "src/example.txt"})
    assert before["text"] == "first"
    with pytest.raises(ValueError):
        operate(tmp_path, {"action": "write", "path": "src/example.txt", "text": "wrong"})
    operate(tmp_path, {"action": "write", "path": "src/example.txt", "text": "second", "expected_sha256": before["sha256"]})
    assert (tmp_path / "src/example.txt").read_text() == "second"


@pytest.mark.parametrize("path", ["../outside", "/etc/passwd", "a/../../outside", ".git/config", ".venv/token", ".env", ".env.local", "x\0y"])
def test_ungranted_paths_refused(tmp_path, path):
    with pytest.raises((PermissionError, ValueError)):
        operate(tmp_path, {"action": "read", "path": path})


def test_symlinks_and_hardlinks_refused(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    external = tmp_path / "synthetic-secret"
    external.write_text("SYNTHETIC")
    (root / "link").symlink_to(external)
    os.link(external, root / "hardlink")
    for path in ["link", "hardlink"]:
        with pytest.raises(OSError):
            operate(root, {"action": "read", "path": path})
        with pytest.raises(OSError):
            operate(root, {"action": "write", "path": path, "text": "changed"})
    assert external.read_text() == "SYNTHETIC"


def test_directory_symlink_refused(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "jump").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(OSError):
        operate(root, {"action": "write", "path": "jump/escape", "text": "no"})
    assert not (tmp_path / "escape").exists()


def test_fifo_refused_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    with pytest.raises(PermissionError):
        operate(tmp_path, {"action": "read", "path": "pipe"})


def test_size_limit_and_stale_digest(tmp_path):
    (tmp_path / "large").write_bytes(b"x" * (MAX_FILE_BYTES + 1))
    with pytest.raises(ValueError):
        operate(tmp_path, {"action": "read", "path": "large"})
    (tmp_path / "small").write_text("fresh")
    with pytest.raises(ValueError):
        operate(tmp_path, {"action": "write", "path": "small", "text": "new", "expected_sha256": hashlib.sha256(b"stale").hexdigest()})


def test_listing_limits_and_hides_local_controls(tmp_path):
    (tmp_path / ".env").write_text("SYNTHETIC")
    (tmp_path / ".git").mkdir()
    for number in range(205):
        (tmp_path / str(number)).touch()
    result = operate(tmp_path, {"action": "list", "path": "."})
    assert result["truncated"] and len(result["entries"]) == 200
    assert not any(e["name"] in {".git", ".env"} for e in result["entries"])


@pytest.mark.parametrize("name", [".envrc", ".ENV.Test", ".GIT", ".VENV", ".LOCAL", "CONFIG.LOCAL.JSON"])
def test_listing_filters_protected_names_before_stat(tmp_path, name):
    (tmp_path / name).write_text("SYNTHETIC")
    (tmp_path / "visible.txt").write_text("visible")
    result = operate(tmp_path, {"action": "list", "path": "."})
    assert result["entries"] == [{"name": "visible.txt", "kind": "file"}]



@pytest.mark.parametrize("crossed", ["subdir", "item"])
def test_file_mode_rejects_different_device_on_open_and_list(tmp_path, monkeypatch, crossed):
    import stat
    from gemini_local_mcp import worker

    (tmp_path / "subdir").mkdir()
    (tmp_path / "subdir" / "item").write_text("synthetic")
    changed = tmp_path / "subdir" if crossed == "subdir" else tmp_path / "subdir" / "item"
    inode = changed.stat().st_ino
    original_fstat = os.fstat
    original_stat = os.stat

    def simulate_device(info):
        if info.st_ino != inode:
            return info
        values = list(info)
        values[stat.ST_DEV] += 1
        return os.stat_result(values)

    monkeypatch.setattr(os, "fstat", lambda fd: simulate_device(original_fstat(fd)))
    monkeypatch.setattr(os, "stat", lambda *a, **kw: simulate_device(original_stat(*a, **kw)))
    with pytest.raises(PermissionError, match="nested filesystem"):
        worker.operate_file_mode(tmp_path, {"action": "read", "path": "subdir/item"})
    listed = worker.operate_file_mode(
        tmp_path, {"action": "list", "path": "." if crossed == "subdir" else "subdir"})
    assert listed["entries"] == [{"name": crossed, "kind": "blocked"}]


def test_file_mode_shares_root_lock_until_replace(tmp_path, monkeypatch):
    import fcntl
    import subprocess
    import sys
    from gemini_local_mcp import worker

    (tmp_path / "item").write_text("old")
    real_replace = os.replace
    probe = """import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(0)
sys.exit(1)
"""

    def check_locked_then_replace(*args, **kwargs):
        assert subprocess.run([sys.executable, "-I", "-c", probe, str(tmp_path)],
                              check=False, timeout=3).returncode == 0
        with pytest.raises(BlockingIOError, match="active command"):
            worker.operate_file_mode(tmp_path, {"action": "list"})
        return real_replace(*args, **kwargs)

    monkeypatch.setattr(os, "replace", check_locked_then_replace)
    worker.operate_file_mode(tmp_path, {"action": "write", "path": "item", "text": "new",
                                       "expected_sha256": hashlib.sha256(b"old").hexdigest()})
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(BlockingIOError, match="active command"):
            worker.operate_file_mode(tmp_path, {"action": "mkdir", "path": "should-not-exist"})
    finally:
        os.close(fd)
    assert not (tmp_path / "should-not-exist").exists()


def test_scan_limit_counts_hidden_entries(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    for name in (".env.a", ".env.b", ".env.c"):
        (tmp_path / name).touch()
    monkeypatch.setattr(worker, "MAX_SCAN_ENTRIES", 2)
    with pytest.raises(ValueError, match="scan entry limit"):
        worker.operate_file_mode(tmp_path, {"action": "list"})


def test_slow_scan_stops_at_deadline(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from types import SimpleNamespace
    from gemini_local_mcp import worker

    for i in range(5):
        (tmp_path / str(i)).touch()
    now = 0
    visited = 0
    real_scandir = os.scandir

    @contextmanager
    def slow_scandir(fd):
        with real_scandir(fd) as entries:
            def delayed_entries():
                nonlocal now, visited
                for entry in entries:
                    visited += 1
                    now += 8
                    yield entry

            yield delayed_entries()

    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(os, "scandir", slow_scandir)
    with pytest.raises(TimeoutError, match="deadline"):
        worker.operate_file_mode(tmp_path, {"action": "list"})
    assert visited == 2


@pytest.mark.parametrize("replaced", [False, True])
def test_partial_new_file_cleanup_preserves_replacement(tmp_path, monkeypatch, replaced):
    from gemini_local_mcp import worker

    target = tmp_path / "item"
    real_write = os.write
    calls = 0

    def fail_after_prefix(fd, buffer):
        nonlocal calls
        calls += 1
        if calls == 1:
            return real_write(fd, buffer[:2])
        if replaced:
            other = tmp_path / "replacement"
            other.write_bytes(b"from another editor")
            os.replace(other, target)
        raise OSError("synthetic write failure")

    monkeypatch.setattr(os, "write", fail_after_prefix)
    with pytest.raises(OSError, match="synthetic write"):
        worker.operate_file_mode(tmp_path, {"action": "write", "path": "item", "text": "longer"})
    assert calls == 2
    if replaced:
        assert target.read_bytes() == b"from another editor"
    else:
        assert not target.exists()


@pytest.mark.parametrize("existing", [False, True])
def test_deadline_while_syncing_never_publishes_late_contents(tmp_path, monkeypatch, existing):
    from types import SimpleNamespace
    from gemini_local_mcp import worker

    request = {"action": "write", "path": "item", "text": "new"}
    target = tmp_path / "item"
    if existing:
        target.write_bytes(b"old")
        request["expected_sha256"] = hashlib.sha256(b"old").hexdigest()
    now = 0

    def slow_sync(fd):
        nonlocal now
        now = 16

    monkeypatch.setattr(worker, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(os, "fsync", slow_sync)
    with pytest.raises(TimeoutError, match="deadline"):
        worker.operate_file_mode(tmp_path, request)
    assert not list(tmp_path.glob(".mcp-write-*"))
    if existing:
        assert target.read_bytes() == b"old"
    else:
        assert not target.exists()


@pytest.mark.parametrize("initial", ["existing", "new", "new_replaced_by_editor"])
def test_cancel_paused_write_and_reuse_thread(tmp_path, monkeypatch, initial):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    from gemini_local_mcp import worker

    target = tmp_path / "item"
    request = {"action": "write", "path": "item", "text": "cancelled data"}
    if initial == "existing":
        target.write_bytes(b"old")
        request["expected_sha256"] = hashlib.sha256(b"old").hexdigest()

    staged, resume, cancel = threading.Event(), threading.Event(), threading.Event()
    original_write = worker.write_data

    def pause_before_publish(fd, data, budget):
        original_write(fd, data, budget)
        staged.set()
        assert resume.wait(timeout=3)

    monkeypatch.setattr(worker, "write_data", pause_before_publish)
    with ThreadPoolExecutor(max_workers=1) as executor:
        job = executor.submit(worker.operate_file_mode, tmp_path, request, cancel_event=cancel)
        try:
            assert staged.wait(timeout=3)
            cancel.set()
            with pytest.raises(BlockingIOError, match="active command"):
                worker.operate_file_mode(tmp_path, {"action": "list"})
            if initial == "new_replaced_by_editor":
                replacement = tmp_path / "another"
                replacement.write_bytes(b"editor data")
                os.replace(replacement, target)
        finally:
            resume.set()

        with pytest.raises(InterruptedError, match="cancelled"):
            job.result(timeout=3)
        if initial == "existing":
            assert target.read_bytes() == b"old"
        elif initial == "new_replaced_by_editor":
            assert target.read_bytes() == b"editor data"
        else:
            assert not target.exists()
        assert not list(tmp_path.glob(".mcp-write-*"))

        other = {"action": "write", "path": "next", "text": "ok"}
        assert executor.submit(worker.operate_file_mode, tmp_path, other).result(timeout=3)["created"]
        assert (tmp_path / "next").read_bytes() == b"ok"


def test_file_mode_honors_cancellation_during_scan(tmp_path, monkeypatch):
    from contextlib import contextmanager
    import threading
    from gemini_local_mcp import worker

    for i in range(4):
        (tmp_path / str(i)).touch()
    cancel = threading.Event()
    real_scandir = os.scandir
    visited = []

    @contextmanager
    def cancel_on_second(fd):
        with real_scandir(fd) as entries:
            def scanned():
                for entry in entries:
                    visited.append(entry.name)
                    if len(visited) == 2:
                        cancel.set()
                    yield entry

            yield scanned()

    monkeypatch.setattr(os, "scandir", cancel_on_second)
    with pytest.raises(InterruptedError, match="cancelled"):
        worker.operate_file_mode(tmp_path, {"action": "list"}, cancel_event=cancel)
    assert len(visited) == 2


def test_find_is_recursive_scoped_and_skips_local_and_dependency_paths(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "scope" / "nested").mkdir(parents=True)
    (tmp_path / "scope" / "a.py").write_text("print('a')")
    (tmp_path / "scope" / "nested" / "b.py").write_text("print('b')")
    (tmp_path / "scope" / "nested" / "note.txt").write_text("note")
    (tmp_path / "scope" / ".env.local").write_text("synthetic")
    (tmp_path / "scope" / "node_modules").mkdir()
    (tmp_path / "scope" / "node_modules" / "hidden.py").write_text("synthetic")
    (tmp_path / "scope" / ".git").mkdir()
    (tmp_path / "scope" / ".git" / "secret.py").write_text("synthetic")

    result = operate(tmp_path, {"action": "find", "path": "scope", "pattern": "*.py"})
    assert {item["path"] for item in result["matches"]} == {
        "scope/a.py", "scope/nested/b.py"
    }
    assert all(item["kind"] == "file" for item in result["matches"])
    assert result["truncated"] is False


def test_find_caps_results_and_validates_limits(tmp_path):
    from gemini_local_mcp.worker import operate

    for name in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / name).touch()
    result = operate(tmp_path, {"action": "find", "pattern": "*.txt", "max_results": 1})
    assert len(result["matches"]) == 1
    assert result["truncated"] is True
    with pytest.raises(ValueError, match="max_results"):
        operate(tmp_path, {"action": "find", "max_results": 201})
    with pytest.raises(ValueError, match="pattern"):
        operate(tmp_path, {"action": "find", "pattern": ""})


def test_find_and_search_skip_symlinks_hardlinks_and_other_devices(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    external = tmp_path.parent / "outside-synthetic.txt"
    external.write_text("Needle from outside")
    (tmp_path / "linked.txt").symlink_to(external)
    os.link(external, tmp_path / "hard.txt")
    (tmp_path / "mounted.txt").write_text("Needle on other device")
    (tmp_path / "allowed.txt").write_text("Needle allowed")
    mounted_inode = (tmp_path / "mounted.txt").stat().st_ino
    real_stat = os.stat

    def simulated_device(*args, **kwargs):
        info = real_stat(*args, **kwargs)
        if info.st_ino != mounted_inode:
            return info
        values = list(info)
        values[2] += 1
        return os.stat_result(values)

    monkeypatch.setattr(os, "stat", simulated_device)
    found = worker.operate(tmp_path, {"action": "find", "pattern": "*.txt"})
    assert {item["path"] for item in found["matches"]} == {"allowed.txt"}
    searched = worker.operate(tmp_path, {"action": "search", "query": "needle"})
    assert [item["path"] for item in searched["matches"]] == ["allowed.txt"]


def test_search_text_case_regex_previews_and_result_limit(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "scope").mkdir()
    (tmp_path / "scope" / "notes.txt").write_text(
        "First NEEDLE\n" + "x" * 300 + "\nneedle 42\nneedle " + "y" * 300 + "\n")
    (tmp_path / "scope" / "binary.dat").write_bytes(b"needle\x00bytes")
    (tmp_path / "scope" / "invalid.txt").write_bytes(b"needle\xff")
    (tmp_path / "scope" / "large.txt").write_bytes(b"needle\n" + b"x" * MAX_FILE_BYTES)

    result = operate(tmp_path, {"action": "search", "path": "scope", "query": "needle"})
    assert [item["line"] for item in result["matches"]] == [1, 3, 4]
    assert [item["path"] for item in result["matches"]] == ["scope/notes.txt"] * 3
    assert result["truncated"] is False
    assert len(result["matches"][0]["text"]) == len("First NEEDLE")
    assert len(result["matches"][2]["text"]) == 240

    regex_result = operate(tmp_path, {
        "action": "search", "path": "scope", "query": r"^needle [0-9]+$",
        "regex": True, "case_sensitive": False,
    })
    assert [item["line"] for item in regex_result["matches"]] == [3]
    with pytest.raises(ValueError, match="max_results"):
        operate(tmp_path, {"action": "search", "query": "needle", "max_results": 101})


@pytest.mark.parametrize("pattern", [r"(a+)+$", r"a*a*", r"a*$", r"(a|aa)+$", r"(a)\1"])
def test_search_rejects_unsafe_regex_constructs(tmp_path, pattern):
    from gemini_local_mcp.worker import operate

    (tmp_path / "data.txt").write_text("a" * 1000 + "b")
    with pytest.raises(ValueError, match="regex"):
        operate(tmp_path, {"action": "search", "query": pattern, "regex": True})


def test_search_regex_scan_work_is_bounded(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    (tmp_path / "long.txt").write_text("a" * 1000 + "\n" + "a" * 1000)
    monkeypatch.setattr(worker, "MAX_REGEX_WORK", 10)
    result = worker.operate(tmp_path, {"action": "search", "query": "^b+", "regex": True})
    assert result == {"matches": [], "truncated": True}


def test_recursive_search_stops_at_scan_limit(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    for name in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / name).write_text("no matches")
    monkeypatch.setattr(worker, "MAX_SCAN_ENTRIES", 2)
    with pytest.raises(ValueError, match="scan entry limit"):
        worker.operate(tmp_path, {"action": "search", "query": "missing"})


def test_file_mode_exposes_the_same_worker_actions_under_workspace_lock(tmp_path):
    from gemini_local_mcp import worker

    (tmp_path / "item.txt").write_text("find this")
    digest = hashlib.sha256(b"find this").hexdigest()
    assert worker.operate_file_mode(tmp_path, {"action": "find", "pattern": "*.txt"})["matches"] == [
        {"path": "item.txt", "kind": "file"}
    ]
    assert worker.operate_file_mode(tmp_path, {"action": "search", "query": "find"})["matches"][0]["path"] == "item.txt"
    assert worker.operate_file_mode(tmp_path, {
        "action": "read", "path": "item.txt", "start_line": 1,
    })["total_lines"] == 1
    edited = worker.operate_file_mode(tmp_path, {
        "action": "edit", "path": "item.txt", "expected_sha256": digest,
        "old_text": "find", "new_text": "inspect",
    })
    assert edited["replacements"] == 1
    assert worker.operate_file_mode(tmp_path, {
        "action": "delete", "path": "item.txt", "expected_sha256": edited["sha256"],
    }) == {"deleted": True}


def test_search_reopens_ancestor_without_following_swapped_symlink(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "item.txt").write_text("safe text")
    outside = tmp_path.parent / "outside-synthetic"
    outside.mkdir()
    (outside / "item.txt").write_text("SYNTHETIC_SECRET")
    real_read_at = worker.read_at
    swapped = False

    def swap_ancestor_then_read(parent, name, budget):
        nonlocal swapped
        if name == "item.txt" and not swapped:
            swapped = True
            os.rename(tmp_path / "sub", tmp_path / "saved-sub")
            (tmp_path / "sub").symlink_to(outside, target_is_directory=True)
        return real_read_at(parent, name, budget)

    monkeypatch.setattr(worker, "read_at", swap_ancestor_then_read)
    result = worker.operate(tmp_path, {"action": "search", "query": "SYNTHETIC_SECRET"})
    assert result["matches"] == []
    assert swapped
    assert (outside / "item.txt").read_text() == "SYNTHETIC_SECRET"


def test_read_line_ranges_preserve_legacy_shape_and_whole_file_digest(tmp_path):
    from gemini_local_mcp.worker import operate

    content = "one\r\ntwo\nthree"
    (tmp_path / "lines.txt").write_text(content, newline="")
    digest = hashlib.sha256(content.encode()).hexdigest()
    legacy = operate(tmp_path, {"action": "read", "path": "lines.txt", "start_line": None, "end_line": None})
    assert legacy == {"text": content, "sha256": digest}
    result = operate(tmp_path, {"action": "read", "path": "lines.txt", "start_line": 2, "end_line": 2})
    assert result == {
        "text": "two\n", "sha256": digest, "start_line": 2,
        "end_line": 2, "total_lines": 3, "truncated": True,
    }
    with pytest.raises(ValueError, match="start_line"):
        operate(tmp_path, {"action": "read", "path": "lines.txt", "start_line": True})


def test_edit_is_unique_atomic_and_requires_current_digest(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "edit.txt").write_text("before target after")
    old_digest = hashlib.sha256(b"before target after").hexdigest()
    result = operate(tmp_path, {
        "action": "edit", "path": "edit.txt", "expected_sha256": old_digest,
        "old_text": "target", "new_text": "changed",
    })
    assert result == {"sha256": hashlib.sha256(b"before changed after").hexdigest(), "replacements": 1}
    assert (tmp_path / "edit.txt").read_text() == "before changed after"
    with pytest.raises(ValueError, match="current file"):
        operate(tmp_path, {
            "action": "edit", "path": "edit.txt", "expected_sha256": old_digest,
            "old_text": "changed", "new_text": "new",
        })


@pytest.mark.parametrize("text,old", [("twice twice", "twice"), ("aaa", "aa")])
def test_edit_refuses_non_unique_and_overlapping_matches(tmp_path, text, old):
    from gemini_local_mcp.worker import operate

    (tmp_path / "edit.txt").write_text(text)
    digest = hashlib.sha256(text.encode()).hexdigest()
    with pytest.raises(ValueError, match="exactly once"):
        operate(tmp_path, {
            "action": "edit", "path": "edit.txt", "expected_sha256": digest,
            "old_text": old, "new_text": "new",
        })
    assert (tmp_path / "edit.txt").read_text() == text


def test_edit_replace_all_counts_actual_replacements_and_enforces_size(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    text = "aaa"
    (tmp_path / "edit.txt").write_text(text)
    digest = hashlib.sha256(text.encode()).hexdigest()
    result = worker.operate(tmp_path, {
        "action": "edit", "path": "edit.txt", "expected_sha256": digest,
        "old_text": "aa", "new_text": "b", "replace_all": True,
    })
    assert result["replacements"] == 1
    assert (tmp_path / "edit.txt").read_text() == "ba"

    too_large = "a" * 10
    (tmp_path / "large.txt").write_text(too_large)
    digest = hashlib.sha256(too_large.encode()).hexdigest()
    monkeypatch.setattr(worker, "MAX_FILE_BYTES", len(too_large) + 2)
    with pytest.raises(ValueError, match="exceeds the size limit"):
        worker.operate(tmp_path, {
            "action": "edit", "path": "large.txt", "expected_sha256": digest,
            "old_text": "a", "new_text": "xxx", "replace_all": True,
        })


def test_preview_and_batch_use_same_original_utf8_bytes(tmp_path):
    from gemini_local_mcp.worker import operate

    path = tmp_path / "edit.txt"
    original = "标题\r\n状态\r\n".encode()
    updated = "状态\r\n完成\r\n".encode()
    path.write_bytes(original)
    digest = hashlib.sha256(original).hexdigest()
    result_digest = hashlib.sha256(updated).hexdigest()
    replacements = [{"old_text": "状态", "new_text": "完成"}, {"old_text": "标题", "new_text": "状态"}]
    request = {"path": path.name, "replacements": replacements}
    preview = operate(tmp_path, {**request, "action": "preview_edit"})
    assert preview == {"sha256": digest, "result_sha256": result_digest, "replacements": 2,
                       "changes": [
                           {"line": 1, "old_text": "标题", "new_text": "状态", "truncated": False},
                           {"line": 2, "old_text": "状态", "new_text": "完成", "truncated": False},
                       ], "truncated": False}
    assert path.read_bytes() == original
    result = operate(tmp_path, {**request, "action": "edit", "expected_sha256": preview["sha256"]})
    assert result == {"sha256": result_digest, "replacements": 2}
    assert path.read_bytes() == updated
    for action in ("preview_edit", "edit"):
        with pytest.raises(ValueError, match="file changed"):
            operate(tmp_path, {**request, "action": action, "expected_sha256": digest})
    assert path.read_bytes() == updated


@pytest.mark.parametrize(("other", "error"), [
    ("cd", "overlap"), ("missing", "exactly once"), ("repeat", "exactly once")
])
def test_conflicting_batches_do_not_write(tmp_path, other, error):
    from gemini_local_mcp.worker import operate

    path = tmp_path / "edit.txt"
    original = b"abcd repeat repeat"
    path.write_bytes(original)
    request = {
        "path": path.name, "expected_sha256": hashlib.sha256(original).hexdigest(),
        "replacements": [{"old_text": "abc", "new_text": "first"}, {"old_text": other, "new_text": "second"}],
    }
    for action in ("preview_edit", "edit"):
        with pytest.raises(ValueError, match=error):
            operate(tmp_path, {**request, "action": action})
    assert path.read_bytes() == original


def test_preview_bounds_output_for_many_or_long_matches(tmp_path):
    from gemini_local_mcp.worker import operate

    path = tmp_path / "edit.txt"
    original = b"word\n" * 30
    path.write_bytes(original)
    preview = operate(tmp_path, {"action": "preview_edit", "path": path.name, "old_text": "word",
                                 "new_text": "a" * 300, "replace_all": True})
    assert preview["replacements"] == 30 and preview["truncated"]
    assert len(preview["changes"]) == 20
    assert len(preview["changes"][0]["new_text"]) == 240 and preview["changes"][0]["truncated"]
    assert path.read_bytes() == original


def test_delete_requires_digest_and_rejects_directories_links_and_protected_files(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "remove.txt").write_text("remove me")
    (tmp_path / "folder").mkdir()
    (tmp_path / ".env.local").write_text("synthetic")
    external = tmp_path.parent / "delete-synthetic"
    external.write_text("synthetic")
    (tmp_path / "link.txt").symlink_to(external)
    os.link(external, tmp_path / "hard.txt")
    digest = hashlib.sha256(b"remove me").hexdigest()
    with pytest.raises(ValueError, match="current file"):
        operate(tmp_path, {"action": "delete", "path": "remove.txt", "expected_sha256": hashlib.sha256(b"stale").hexdigest()})
    for path in ("folder", "link.txt", "hard.txt"):
        with pytest.raises(OSError):
            operate(tmp_path, {"action": "delete", "path": path, "expected_sha256": digest})
    with pytest.raises(PermissionError):
        operate(tmp_path, {"action": "delete", "path": ".env.local", "expected_sha256": digest})
    assert operate(tmp_path, {"action": "delete", "path": "remove.txt", "expected_sha256": digest}) == {"deleted": True}
    assert not (tmp_path / "remove.txt").exists()


def test_delete_refuses_same_inode_change_during_hashing(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    target = tmp_path / "item.txt"
    target.write_bytes(b"before")
    digest = hashlib.sha256(b"before").hexdigest()
    real_read = os.read
    mutated = False

    def mutate_after_read(fd, count):
        nonlocal mutated
        data = real_read(fd, count)
        if data and not mutated:
            mutated = True
            writer = os.open(target, os.O_WRONLY)
            try:
                os.pwrite(writer, b"changed", 0)
            finally:
                os.close(writer)
        return data

    monkeypatch.setattr(os, "read", mutate_after_read)
    with pytest.raises(ValueError, match="changed while preparing"):
        worker.operate(tmp_path, {"action": "delete", "path": "item.txt", "expected_sha256": digest})
    assert mutated
    assert target.read_bytes() == b"changed"


def test_inspect_notes_sorts_pages_parses_frontmatter_and_skips_fenced_headings(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "nested").mkdir()
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "hidden.md").write_text("# hidden")
    (tmp_path / ".env.md").write_text("# protected")
    (tmp_path / "z.md").write_text("# Zed\n")
    (tmp_path / "nested" / "a.md").write_text(
        "---\n"
        'title: "A book"\n'
        "tags:\n"
        "  - history\n"
        "  - notes\n"
        "rating: 5\n"
        "...\n"
        "# Introduction\n"
        "```markdown\n"
        "# Not a heading\n"
        "```\n"
        "## Chapter One ##\n"
        "#### Too deep\n"
        "~~~\n"
        "### Also hidden\n"
        "~~~\n"
    )
    (tmp_path / "ignored.txt").write_text("# plain text")
    result = operate(tmp_path, {"action": "inspect_notes", "pattern": "*"})

    assert [note["path"] for note in result["notes"]] == ["nested/a.md", "z.md"]
    note = result["notes"][0]
    assert note["frontmatter"] == {"title": "A book", "tags": ["history", "notes"], "rating": "5"}
    assert note["headings"] == ["Introduction", "Chapter One"]
    assert note["total_lines"] == 16
    assert note["size_bytes"] == len((tmp_path / "nested" / "a.md").read_bytes())
    assert note["modified_utc"].endswith("Z")
    assert result["truncated"] is False

    page = operate(tmp_path, {
        "action": "inspect_notes", "pattern": "*.md", "offset": 1, "max_files": 1,
    })
    assert [item["path"] for item in page["notes"]] == ["z.md"]
    assert page == {"notes": page["notes"], "truncated": False}


def test_inspect_notes_validates_pagination_and_skips_invalid_utf8(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "a.md").write_bytes(b"# valid\n")
    (tmp_path / "b.md").write_bytes(b"# invalid \xff\n")
    with pytest.raises(ValueError, match="offset"):
        operate(tmp_path, {"action": "inspect_notes", "offset": True})
    with pytest.raises(ValueError, match="max_files"):
        operate(tmp_path, {"action": "inspect_notes", "max_files": 51})
    with pytest.raises(ValueError, match="max_headings"):
        operate(tmp_path, {"action": "inspect_notes", "max_headings": 31})
    result = operate(tmp_path, {"action": "inspect_notes", "max_headings": 0})
    assert [item["path"] for item in result["notes"]] == ["a.md"]
    assert result["notes"][0]["headings"] == []


def test_inspect_notes_caps_response_and_advances_pagination(tmp_path, monkeypatch):
    from gemini_local_mcp import worker

    (tmp_path / "a.md").write_text("# A\n")
    (tmp_path / "b.md").write_text("# B\n")
    monkeypatch.setattr(worker, "MAX_NOTES_OUTPUT_BYTES", 100)
    first = worker.operate(tmp_path, {"action": "inspect_notes", "max_files": 2})
    assert first["notes"] == []
    assert first["truncated"] is True
    assert first["next_offset"] == 1
    second = worker.operate(tmp_path, {"action": "inspect_notes", "offset": first["next_offset"]})
    assert second["next_offset"] > first["next_offset"]


def test_inspect_notes_large_page_is_capped_at_64k(tmp_path):
    from gemini_local_mcp.worker import MAX_NOTES_OUTPUT_BYTES, operate

    long_heading = "# " + "x" * 254 + "\n"
    for number in range(12):
        (tmp_path / f"{number:02}.md").write_text(long_heading * 30)
    result = operate(tmp_path, {"action": "inspect_notes", "max_files": 12, "max_headings": 30})
    assert len(__import__("json").dumps(result, ensure_ascii=False).encode("utf-8")) <= MAX_NOTES_OUTPUT_BYTES
    assert result["truncated"] is True
    assert result["next_offset"] == len(result["notes"])


def test_read_files_batch_reads_lines_and_redacts_rejected_paths(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "notes").mkdir()
    content = "第一行\nsecond\nthird"
    (tmp_path / "notes" / "book.md").write_text(content)
    (tmp_path / ".env.local").write_text("SYNTHETIC_SECRET")
    external = tmp_path.parent / "outside-batch-secret.txt"
    external.write_text("SYNTHETIC_OUTSIDE")
    (tmp_path / "linked.md").symlink_to(external)

    result = operate(tmp_path, {
        "action": "read_files_batch",
        "path": "../this-ignored-because-batch-has-no-main-path",
        "paths": ["notes/book.md", "../outside-batch-secret.txt", ".env.local", "missing.md", "linked.md"],
        "max_lines_per_file": 1,
    })
    assert result["files"][0] == {
        "path": "notes/book.md", "ok": True, "text": "第一行\n",
        "sha256": hashlib.sha256(content.encode()).hexdigest(), "total_lines": 3, "truncated": True,
    }
    assert result["files"][1] == {"path": "[refused]", "ok": False, "error": "path refused"}
    assert result["files"][2] == {"path": "[refused]", "ok": False, "error": "path refused"}
    assert result["files"][3] == {"path": "missing.md", "ok": False, "error": "file could not be read"}
    assert result["files"][4] == {"path": "linked.md", "ok": False, "error": "file could not be read"}
    assert "outside-batch-secret" not in str(result)
    assert "SYNTHETIC" not in str(result)
    assert result["truncated"] is False


def test_read_files_batch_limits_aggregate_text_to_200k(tmp_path):
    from gemini_local_mcp.worker import MAX_BATCH_TEXT_BYTES, operate

    (tmp_path / "a.txt").write_text("a" * 150_000)
    (tmp_path / "b.txt").write_text("界" * 80_000)
    result = operate(tmp_path, {"action": "read_files_batch", "paths": ["a.txt", "b.txt"]})
    assert sum(len(item.get("text", "").encode("utf-8")) for item in result["files"]) <= MAX_BATCH_TEXT_BYTES
    assert result["files"][0]["truncated"] is False
    assert result["files"][1]["truncated"] is True
    assert result["truncated"] is True


def test_read_files_batch_validates_shape_and_per_file_line_limit(tmp_path):
    from gemini_local_mcp.worker import operate

    (tmp_path / "file.txt").write_text("one\ntwo\n")
    with pytest.raises(ValueError, match="paths"):
        operate(tmp_path, {"action": "read_files_batch", "paths": []})
    with pytest.raises(ValueError, match="max_lines_per_file"):
        operate(tmp_path, {"action": "read_files_batch", "paths": ["file.txt"], "max_lines_per_file": True})
    result = operate(tmp_path, {"action": "read_files_batch", "paths": ["file.txt"], "max_lines_per_file": 1})
    assert result["files"][0]["text"] == "one\n"
    assert result["files"][0]["total_lines"] == 2
    assert result["files"][0]["truncated"] is True


def test_ranged_read_streams_large_files_and_hashes_the_entire_content(tmp_path):
    from gemini_local_mcp.worker import MAX_FILE_BYTES, MAX_RANGED_FILE_BYTES, operate

    contents = "x\n" * 180_000
    path = tmp_path / "large.txt"
    path.write_text(contents)
    digest = hashlib.sha256(contents.encode()).hexdigest()
    result = operate(tmp_path, {"action": "read", "path": "large.txt", "start_line": 170_000, "end_line": 170_001})
    assert result["text"] == "x\nx\n"
    assert result["sha256"] == digest
    assert result["total_lines"] == 180_000
    assert result["end_line"] == 170_001
    with pytest.raises(ValueError, match="size limit"):
        operate(tmp_path, {"action": "read", "path": "large.txt"})
    with pytest.raises(ValueError, match="selected range"):
        operate(tmp_path, {"action": "read", "path": "large.txt", "start_line": 1, "end_line": 180_000})

    over_limit = "z" * (MAX_RANGED_FILE_BYTES + 1)
    (tmp_path / "over.txt").write_text(over_limit)
    with pytest.raises(ValueError, match="size limit"):
        operate(tmp_path, {"action": "read", "path": "over.txt", "start_line": 1})
    assert len(contents.encode()) > MAX_FILE_BYTES
