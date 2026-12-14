"""Bounded, read-only Git views for explicitly granted workspaces."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

from . import sandbox, worker


MAX_GIT_OUTPUT_BYTES = 65536
_PROTECTED_HEADER = re.compile(
    r"(?:^|[/ ])(?:\.env[^/ ]*|\.venv|\.local|config\.local\.json)(?=$|[ /])",
    re.IGNORECASE,
)


class GitToolError(RuntimeError):
    """A safe user-facing Git refusal without raw Git diagnostics."""


def _safe_text(value: str) -> str:
    """Keep control bytes from becoming terminal or record separators."""
    output = []
    for char in value:
        if char == "\n":
            output.append(r"\n")
        elif char == "\r":
            output.append(r"\r")
        elif char == "\t":
            output.append(r"\t")
        elif unicodedata.category(char) == "Cc":
            output.append(f"\\u{ord(char):04x}")
        else:
            output.append(char)
    return "".join(output)


def _is_protected_path(path: str) -> bool:
    return any(worker.protected_name(part) for part in path.split("/"))


def _run(root: Path, args: list[str], *, exclude_node_modules: bool) -> dict:
    result = sandbox.run_git_command(
        root, args, timeout_seconds=15, max_output_bytes=MAX_GIT_OUTPUT_BYTES,
        exclude_node_modules=exclude_node_modules,
    )
    if result.get("timed_out"):
        raise GitToolError("Git operation exceeded its 15-second limit")
    if result.get("exit_code") != 0:
        # stderr can contain repository paths and is deliberately not forwarded.
        raise GitToolError("Git operation could not read this workspace")
    return result


def _pathspec_exclusions(*, exclude_node_modules: bool) -> list[str]:
    # `top,icase,glob` applies the same protected-name policy at every depth.
    exclusions = [
        ":(exclude,top,icase,glob)**/.git",
        ":(exclude,top,icase,glob)**/.git/**",
        ":(exclude,top,icase,glob)**/.env*",
        ":(exclude,top,icase,glob)**/.env*/**",
        ":(exclude,top,icase,glob)**/.venv",
        ":(exclude,top,icase,glob)**/.venv/**",
        ":(exclude,top,icase,glob)**/.local",
        ":(exclude,top,icase,glob)**/.local/**",
        ":(exclude,top,icase,glob)**/config.local.json",
        ":(exclude,top,icase,glob)**/config.local.json/**",
    ]
    if exclude_node_modules:
        exclusions.extend((":(exclude,top,icase,glob)**/node_modules",
                           ":(exclude,top,icase,glob)**/node_modules/**"))
    return exclusions


def _status_result(stdout: str, truncated: bool) -> dict:
    result = {
        "branch": None,
        "oid": None,
        "upstream": None,
        "ahead": 0,
        "behind": 0,
        "changes": [],
        "truncated": truncated,
    }
    tokens = stdout.split("\0")
    # Porcelain v2 -z terminates each complete header or record with NUL.
    if tokens and tokens[-1] == "":
        tokens.pop()
    elif truncated and tokens:
        tokens.pop()

    for token in tokens:
        if token.startswith("# "):
            key, _, value = token[2:].partition(" ")
            if key == "branch.head":
                result["branch"] = _safe_text(value)
            elif key == "branch.oid":
                result["oid"] = None if value == "(initial)" else value
            elif key == "branch.upstream":
                result["upstream"] = _safe_text(value)
            elif key == "branch.ab":
                ahead, _, behind = value.partition(" ")
                try:
                    result["ahead"] = int(ahead.removeprefix("+"))
                    result["behind"] = int(behind.removeprefix("-"))
                except ValueError:
                    result["ahead"] = result["behind"] = 0
            continue

        fields = token.split(" ", 8)
        kind = fields[0] if fields else ""
        if token.startswith("? "):
            path = token[2:]
            row = {"kind": "untracked", "index": "?", "worktree": "?", "path": path}
        elif kind == "1" and len(fields) == 9:
            path = fields[8]
            xy = fields[1]
            row = {"kind": "changed", "index": xy[0], "worktree": xy[1],
                   "submodule": fields[2], "path": path}
        elif kind == "2":
            # --no-renames normally avoids this form. Keep a defensive parser
            # for Git versions or repositories that still report it.
            rename_fields = token.split(" ", 9)
            if len(rename_fields) != 10:
                continue
            path = rename_fields[9]
            row = {"kind": "renamed", "index": rename_fields[1][0],
                   "worktree": rename_fields[1][1], "path": path}
        elif kind == "u":
            unmerged_fields = token.split(" ", 10)
            if len(unmerged_fields) != 11:
                continue
            path = unmerged_fields[10]
            row = {"kind": "unmerged", "index": unmerged_fields[1][0],
                   "worktree": unmerged_fields[1][1], "path": path}
        else:
            continue
        if _is_protected_path(path):
            continue
        row["path"] = _safe_text(path)
        result["changes"].append(row)
    return result


def git_status(root: Path, *, exclude_node_modules: bool = False) -> dict:
    """Return a structured branch and change summary for a real Git worktree."""
    root = Path(root)
    args = [
        "status", "--porcelain=v2", "--branch", "-z", "--untracked-files=all",
        "--ignore-submodules=all", "--no-renames", "--",
        ".", *_pathspec_exclusions(exclude_node_modules=exclude_node_modules),
    ]
    result = _run(root, args, exclude_node_modules=exclude_node_modules)
    return _status_result(result["stdout"], bool(result["truncated"]))


def _filter_diff(diff: str) -> str:
    """Drop whole patch sections whose header names a protected path."""
    sections = re.split(r"(?m)(?=^diff --git )", diff)
    visible = []
    for section in sections:
        if not section:
            continue
        first_line = section.splitlines()[0] if section.splitlines() else ""
        if first_line.startswith("diff --git ") and _PROTECTED_HEADER.search(first_line):
            continue
        visible.append(section)
    return "".join(visible)


def git_diff(root: Path, staged: bool = False, path: str | None = None, *,
             exclude_node_modules: bool = False) -> dict:
    """Return a bounded, filtered worktree or index diff."""
    if type(staged) is not bool:
        raise ValueError("staged must be a boolean")
    args = ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames",
            "--ignore-submodules=all"]
    if staged:
        args.append("--cached")
    args.append("--")
    if path is None:
        args.append(".")
    else:
        if not isinstance(path, str):
            raise ValueError("path must be a workspace-relative path")
        if path.startswith("-"):
            raise ValueError("path must not start with a dash")
        components = worker.parts(path)
        normalized = "/".join(components) or "."
        if normalized.startswith("-"):
            raise ValueError("path must not start with a dash")
        # Prefix user input with literal pathspec magic; fixed exclusion magic
        # below still remains active, while wildcard-looking names stay literal.
        args.append(f":(literal){normalized}")
    args.extend(_pathspec_exclusions(exclude_node_modules=exclude_node_modules))
    result = _run(Path(root), args, exclude_node_modules=exclude_node_modules)
    return {"diff": _filter_diff(result["stdout"]), "truncated": bool(result["truncated"])}


def git_log(root: Path, limit: int = 10, *, exclude_node_modules: bool = False) -> dict:
    """Return up to thirty recent commits with fixed fields and no raw metadata."""
    if type(limit) is not int or not 1 <= limit <= 30:
        raise ValueError("limit must be between 1 and 30")
    # `git log` exits nonzero on an unborn branch. The fixed status command
    # distinguishes that normal state without returning Git's raw stderr.
    status = git_status(root, exclude_node_modules=exclude_node_modules)
    if status["oid"] is None and not status["truncated"]:
        return {"commits": [], "truncated": False}
    format_string = "%H%x00%an%x00%aI%x00%s"
    result = _run(Path(root), [
        "log", "-n", str(limit), "--date=iso-strict", "--no-decorate",
        "--no-show-signature", "--no-patch", f"--pretty=format:{format_string}", "-z",
    ], exclude_node_modules=exclude_node_modules)
    tokens = result["stdout"].split("\0")
    if tokens and tokens[-1] == "":
        tokens.pop()
    # A byte cap may cut a record mid-field; expose only complete commits.
    complete = len(tokens) - (len(tokens) % 4)
    commits = []
    for offset in range(0, complete, 4):
        commit, author, date, subject = tokens[offset:offset + 4]
        commits.append({"commit": commit, "author": _safe_text(author), "date": date,
                        "subject": _safe_text(subject)})
    return {"commits": commits, "truncated": bool(result["truncated"])}
