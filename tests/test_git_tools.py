import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from gemini_local_mcp import sandbox
from gemini_local_mcp.git_tools import git_diff, git_log, git_status


pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS Seatbelt")


@pytest.fixture
def git_binary():
    return sandbox._trusted_git_binary(time.monotonic() + 10)[0]


def _git(binary: Path, root: Path, *args: str) -> str:
    result = subprocess.run(
        [str(binary), *args], cwd=root, check=True, capture_output=True, text=True,
        env={"HOME": "/dev/null", "LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
    )
    return result.stdout


@pytest.fixture
def repository(tmp_path, git_binary):
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    _git(git_binary, root, "init", "-q")
    _git(git_binary, root, "config", "user.name", "Synthetic Author")
    _git(git_binary, root, "config", "user.email", "synthetic@example.invalid")
    (root / "visible.txt").write_text("first version\n", encoding="utf-8")
    (root / "glob[1].txt").write_text("glob first\n", encoding="utf-8")
    (root / ".env.local").write_text("SYNTHETIC_SECRET_ALPHA\n", encoding="utf-8")
    (root / ".local").mkdir()
    (root / ".local" / "private.txt").write_text("SYNTHETIC_SECRET_BETA\n", encoding="utf-8")
    (root / ".venv").mkdir()
    (root / ".venv" / "private.txt").write_text("SYNTHETIC_SECRET_GAMMA\n", encoding="utf-8")
    (root / "config.local.json").write_text('{"secret":"SYNTHETIC_SECRET_DELTA"}\n', encoding="utf-8")
    (root / "Nested").mkdir()
    (root / "Nested" / ".ENV.backup").write_text("SYNTHETIC_SECRET_EPSILON\n", encoding="utf-8")
    (root / "Nested" / "config.local.json").write_text("SYNTHETIC_SECRET_ZETA\n", encoding="utf-8")
    _git(git_binary, root, "add", "--all")
    _git(git_binary, root, "commit", "-q", "-m", "synthetic initial commit")
    return root


def _snapshot(root: Path) -> dict[str, str]:
    values = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            values[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    return values


def test_status_and_diff_filter_protected_paths_and_parse_space_names(repository):
    (repository / "visible.txt").write_text("visible changed\n", encoding="utf-8")
    (repository / ".env.local").write_text("SYNTHETIC_SECRET_NEW\n", encoding="utf-8")
    (repository / ".local" / "private.txt").write_text("SYNTHETIC_SECRET_NEWER\n", encoding="utf-8")
    (repository / "config.local.json").write_text("SYNTHETIC_SECRET_NEWEST\n", encoding="utf-8")
    (repository / "untracked name.txt").write_text("untracked\n", encoding="utf-8")

    before = _snapshot(repository)
    status = git_status(repository)
    paths = {row["path"] for row in status["changes"]}
    assert status["branch"]
    assert status["oid"]
    assert "visible.txt" in paths
    assert "untracked name.txt" in paths
    assert not any("SYNTHETIC_SECRET" in path or path.startswith((".env", ".local", ".venv", "config.local"))
                   for path in paths)

    diff = git_diff(repository)
    assert "visible changed" in diff["diff"]
    assert "SYNTHETIC_SECRET" not in diff["diff"]
    assert "untracked name.txt" not in diff["diff"]
    assert _snapshot(repository) == before


def test_staged_diff_path_is_literal_and_leading_dash_is_rejected(repository):
    (repository / "glob[1].txt").write_text("glob second\n", encoding="utf-8")
    # Stage with the test setup Git binary, without invoking the Git tool.
    binary = sandbox._trusted_git_binary(time.monotonic() + 10)[0]
    _git(binary, repository, "add", "--", "glob[1].txt")

    staged = git_diff(repository, staged=True, path="glob[1].txt")
    assert "glob second" in staged["diff"]
    assert "visible.txt" not in staged["diff"]
    with pytest.raises(ValueError, match="dash"):
        git_diff(repository, path="-leading.txt")
    with pytest.raises((PermissionError, ValueError)):
        git_diff(repository, path=".ENV.private")


def test_status_escapes_control_characters_in_untracked_names(repository):
    (repository / "untracked\nname.txt").write_text("synthetic\n", encoding="utf-8")
    (repository / "untracked\tname.txt").write_text("synthetic\n", encoding="utf-8")
    paths = {row["path"] for row in git_status(repository)["changes"]}
    assert r"untracked\nname.txt" in paths
    assert r"untracked\tname.txt" in paths


def test_status_handles_chinese_worktree_names(repository):
    (repository / "中文文件.txt").write_text("synthetic\n", encoding="utf-8")
    paths = {row["path"] for row in git_status(repository)["changes"]}
    assert "中文文件.txt" in paths


def test_node_modules_exclusion_preserves_git_reads_without_scanning_dependencies(repository, git_binary, monkeypatch):
    dependency = repository / "Nested" / "Node_Modules"
    dependency.mkdir()
    (dependency / "fixture.txt").write_text("dependency before")
    _git(git_binary, repository, "add", "Nested/Node_Modules")
    _git(git_binary, repository, "commit", "-qm", "synthetic dependency commit")
    (dependency / "fixture.txt").write_text("dependency after")
    for index in range(20):
        (dependency / f"{index}.txt").touch()
    (repository / "visible.txt").write_text("visible after")
    monkeypatch.setattr(sandbox, "MAX_PREFLIGHT_ENTRIES", 14)

    with pytest.raises(sandbox.SandboxUnavailable, match="entry limit"):
        git_log(repository, limit=1)
    log = git_log(repository, limit=1, exclude_node_modules=True)
    assert log["commits"][0]["subject"] == "synthetic dependency commit"
    status = git_status(repository, exclude_node_modules=True)
    assert {entry["path"] for entry in status["changes"]} == {"visible.txt"}
    assert "visible after" in git_diff(repository, exclude_node_modules=True)["diff"]
    assert git_diff(repository, path="Nested/Node_Modules/fixture.txt", exclude_node_modules=True)["diff"] == ""


def test_git_log_returns_fixed_fields_and_respects_limit(repository):
    log = git_log(repository, limit=1)
    assert len(log["commits"]) == 1
    assert set(log["commits"][0]) == {"commit", "author", "date", "subject"}
    assert log["commits"][0]["author"] == "Synthetic Author"
    assert log["commits"][0]["subject"] == "synthetic initial commit"
    for limit in (0, 31, True, 1.5):
        with pytest.raises(ValueError, match="limit"):
            git_log(repository, limit=limit)


def test_unborn_repository_returns_empty_log(tmp_path, git_binary):
    root = (tmp_path / "unborn").resolve()
    root.mkdir()
    _git(git_binary, root, "init", "-q")
    status = git_status(root)
    assert status["oid"] is None
    assert git_log(root) == {"commits": [], "truncated": False}


def test_non_repository_and_gitfile_or_symlink_are_refused(tmp_path, git_binary):
    empty = (tmp_path / "empty").resolve()
    empty.mkdir()
    with pytest.raises(RuntimeError, match="supported Git repository"):
        git_status(empty)

    gitfile = (tmp_path / "gitfile").resolve()
    gitfile.mkdir()
    (gitfile / ".git").write_text("gitdir: /private/elsewhere\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="real .git directory"):
        git_status(gitfile)

    target = (tmp_path / "real-git-dir").resolve()
    target.mkdir()
    linked = (tmp_path / "linked-git").resolve()
    linked.mkdir()
    (linked / ".git").symlink_to(target, target_is_directory=True)
    with pytest.raises(RuntimeError, match="real .git directory"):
        git_status(linked)


def test_visible_hardlink_is_rejected_before_git_can_diff_it(repository, tmp_path):
    secret = (tmp_path / "out-of-scope-secret.txt").resolve()
    secret.write_text("SYNTHETIC_OUT_OF_SCOPE\n", encoding="utf-8")
    os.link(secret, repository / "visible-alias.txt")
    with pytest.raises(RuntimeError, match="hardlinked"):
        git_diff(repository)


def test_repository_filter_cannot_execute_an_external_process(repository, tmp_path):
    binary = sandbox._trusted_git_binary(time.monotonic() + 10)[0]
    marker = (tmp_path / "external-filter-ran").resolve()
    _git(binary, repository, "config", "filter.probe.clean", f"touch {marker} && cat")
    _git(binary, repository, "config", "filter.probe.required", "true")
    (repository / ".gitattributes").write_text("*.txt filter=probe\n", encoding="utf-8")
    (repository / "visible.txt").write_text("filtered content\n", encoding="utf-8")
    try:
        git_diff(repository)
    except RuntimeError:
        pass  # A blocked required filter may make Git refuse the diff.
    assert not marker.exists()


def test_host_git_environment_does_not_redirect_the_repository(repository, monkeypatch):
    monkeypatch.setenv("GIT_DIR", str(repository.parent / "not-the-repository"))
    monkeypatch.setenv("GIT_WORK_TREE", str(repository.parent))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(repository / ".env.local"))
    status = git_status(repository)
    assert status["oid"]
    assert not any(path.startswith(".env") for path in (row["path"] for row in status["changes"]))
