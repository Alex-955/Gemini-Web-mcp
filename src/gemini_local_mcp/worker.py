"""Bounded filesystem operations for the HTTP worker and file-only stdio server.

Directory descriptors and O_NOFOLLOW protect traversal as well as final opens.
Synthetic tests never read real personal secrets. Host users remain trusted.
"""

from __future__ import annotations

from bisect import bisect_right
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
import fcntl
import heapq
import hashlib
import codecs
from itertools import accumulate
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import sys
import threading
import time

MAX_FILE_BYTES = 262144
MAX_EDIT_REPLACEMENTS = 32
MAX_PREVIEW_CHANGES = 20
MAX_PREVIEW_TEXT_CHARS = 240
MAX_RANGED_FILE_BYTES = 2 * 1024 * 1024
MAX_BATCH_TEXT_BYTES = 200 * 1024
MAX_NOTES_OUTPUT_BYTES = 64 * 1024
MAX_NOTES_PATH_BYTES = 4 * 1024 * 1024
MAX_NOTE_PARSE_LINE_CHARS = 8192
MAX_FRONTMATTER_BYTES = 16 * 1024
MAX_FRONTMATTER_FIELDS = 20
MAX_FRONTMATTER_VALUE_CHARS = 256
MAX_FRONTMATTER_LIST_ITEMS = 10
MAX_FRONTMATTER_TOTAL_CHARS = 4096
MAX_HEADING_CHARS = 256
MAX_ENTRIES = 200
MAX_SCAN_ENTRIES = 100_000
OPERATION_TIMEOUT_SECONDS = 15
PROTECTED_NAMES = frozenset({".git", ".venv", ".local", "config.local.json"})
SKIPPED_DIRECTORY_NAMES = frozenset({"node_modules", "__pycache__", ".pytest_cache"})
MAX_FIND_RESULTS = 200
MAX_SEARCH_RESULTS = 100
MAX_FIND_PATTERN_CHARS = 256
MAX_SEARCH_QUERY_CHARS = 4096
MAX_REGEX_PATTERN_CHARS = 128
MAX_REGEX_WORK = 10_000_000
MAX_FIND_OUTPUT_BYTES = 64 * 1024
MAX_SEARCH_OUTPUT_BYTES = 32 * 1024
MAX_PENDING_PATH_BYTES = 4 * 1024 * 1024
SEARCH_PREVIEW_CHARS = 240


def protected_name(name: str) -> bool:
    folded = name.casefold()
    return folded in PROTECTED_NAMES or folded.startswith(".env")


def parts(path: str) -> tuple[str, ...]:
    if not isinstance(path, str) or not path or "\0" in path or len(path) > 4096:
        raise ValueError("invalid relative path")
    parsed = PurePosixPath(path)
    if parsed.is_absolute() or ".." in parsed.parts:
        raise PermissionError("only workspace-relative paths are allowed")
    if any(protected_name(p) for p in parsed.parts):
        raise PermissionError("this path is reserved for local administration")
    return parsed.parts


@dataclass(frozen=True)
class OperationBudget:
    deadline: float
    cancel_event: threading.Event | None

    def check(self) -> None:
        # Kernel calls and an already-committed rename cannot be undone.
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise InterruptedError("filesystem operation cancelled")
        if time.monotonic() >= self.deadline:
            raise TimeoutError("filesystem operation exceeded its deadline")


@contextlib.contextmanager
def directory(root_fd: int, components: tuple[str, ...], budget: OperationBudget):
    device = os.fstat(root_fd).st_dev
    fd = os.dup(root_fd)
    try:
        for component in components:
            budget.check()
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            if os.fstat(fd).st_dev != device:
                raise PermissionError("nested filesystems are not allowed")
        yield fd
    finally:
        os.close(fd)


def _read_at_limited(parent: int, name: str, budget: OperationBudget,
                     maximum: int) -> tuple[bytes, int, str, os.stat_result]:
    budget.check()
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_dev != os.fstat(parent).st_dev:
            raise PermissionError("nested filesystems are not allowed")
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PermissionError("only regular files with a single link are allowed")
        if info.st_size > maximum:
            raise ValueError("file exceeds the size limit")
        data = bytearray()
        digest = hashlib.sha256()
        while len(data) <= maximum:
            budget.check()
            block = os.read(fd, min(65536, maximum + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            digest.update(block)
        budget.check()
        if len(data) > maximum:
            raise ValueError("file exceeds the size limit")
        after = os.fstat(fd)
        if (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink):
            raise ValueError("file changed while reading")
        return bytes(data), stat.S_IMODE(info.st_mode), digest.hexdigest(), info
    finally:
        os.close(fd)


def read_at(parent: int, name: str, budget: OperationBudget) -> tuple[bytes, int]:
    data, mode, _, _ = _read_at_limited(parent, name, budget, MAX_FILE_BYTES)
    return data, mode


def read_workspace_file(root_fd: int, relative: str, budget: OperationBudget) -> bytes:
    """Read an internally discovered path without following any path component."""
    components = parts(relative)
    if not components:
        raise ValueError("a file path is required")
    with directory(root_fd, components[:-1], budget) as parent:
        data, _ = read_at(parent, components[-1], budget)
        return data


def read_ranged(data: bytes, request: dict, *, digest: str | None = None) -> dict:
    text = data.decode("utf-8")
    digest = digest or hashlib.sha256(data).hexdigest()
    if request.get("start_line") is None and request.get("end_line") is None:
        return {"text": text, "sha256": digest}

    lines = text.splitlines(keepends=True)
    total_lines = len(lines)
    start = request.get("start_line")
    end = request.get("end_line")
    if start is None:
        start = 1
    if type(start) is not int or start < 1:
        raise ValueError("start_line must be a positive integer")
    if end is None:
        end = max(start, total_lines)
    if type(end) is not int or end < 1:
        raise ValueError("end_line must be a positive integer")
    if end < start:
        raise ValueError("end_line must be greater than or equal to start_line")
    selected = "".join(lines[start - 1:end])
    if len(selected.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError("selected range exceeds the size limit")
    actual_end = min(end, max(start, total_lines))
    return {
        "text": selected,
        "sha256": digest,
        "start_line": start,
        "end_line": actual_end,
        "total_lines": total_lines,
        "truncated": start > 1 or end < total_lines,
    }


def read_ranged_at(parent: int, name: str, request: dict,
                   budget: OperationBudget) -> dict:
    """Stream a ranged UTF-8 read, retaining only selected lines and the digest."""
    start = request.get("start_line")
    end = request.get("end_line")
    if start is None:
        start = 1
    if type(start) is not int or start < 1:
        raise ValueError("start_line must be a positive integer")
    if end is not None and (type(end) is not int or end < 1):
        raise ValueError("end_line must be a positive integer")
    if end is not None and end < start:
        raise ValueError("end_line must be greater than or equal to start_line")

    budget.check()
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        before = os.fstat(fd)
        if before.st_dev != os.fstat(parent).st_dev:
            raise PermissionError("nested filesystems are not allowed")
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise PermissionError("only regular files with a single link are allowed")
        if before.st_size > MAX_RANGED_FILE_BYTES:
            raise ValueError("file exceeds the size limit")

        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        digest = hashlib.sha256()
        bytes_read = 0
        total_lines = 0
        line_parts: list[str] = []
        selected_parts: list[str] = []
        selected_bytes = 0
        line_has_chars = False
        pending_cr = False

        def selected_line() -> bool:
            number = total_lines + 1
            return number >= start and (end is None or number <= end)

        def append(character: str) -> None:
            nonlocal selected_bytes, line_has_chars
            line_has_chars = True
            if selected_line():
                selected_bytes += len(character.encode("utf-8"))
                if selected_bytes > MAX_FILE_BYTES:
                    raise ValueError("selected range exceeds the size limit")
                line_parts.append(character)

        def finish_line() -> None:
            nonlocal total_lines, line_parts, line_has_chars
            if selected_line():
                selected_parts.extend(line_parts)
            total_lines += 1
            line_parts = []
            line_has_chars = False

        def consume(decoded: str) -> None:
            nonlocal pending_cr
            for index, character in enumerate(decoded):
                if index % 4096 == 0:
                    budget.check()
                if pending_cr:
                    if character == "\n":
                        append(character)
                        finish_line()
                        pending_cr = False
                        continue
                    finish_line()
                    pending_cr = False
                if character == "\r":
                    append(character)
                    pending_cr = True
                elif character in _SPLITLINE_CHARS:
                    append(character)
                    finish_line()
                else:
                    append(character)

        while True:
            budget.check()
            block = os.read(fd, min(65536, MAX_RANGED_FILE_BYTES + 1 - bytes_read))
            if not block:
                break
            bytes_read += len(block)
            if bytes_read > MAX_RANGED_FILE_BYTES:
                raise ValueError("file exceeds the size limit")
            digest.update(block)
            consume(decoder.decode(block, final=False))
        consume(decoder.decode(b"", final=True))
        if pending_cr or line_has_chars:
            finish_line()
        budget.check()

        after = os.fstat(fd)
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink):
            raise ValueError("file changed while reading")
        selected = "".join(selected_parts)
        actual_end = min(end if end is not None else max(start, total_lines), max(start, total_lines))
        return {
            "text": selected,
            "sha256": digest.hexdigest(),
            "start_line": start,
            "end_line": actual_end,
            "total_lines": total_lines,
            "truncated": start > 1 or (end is not None and end < total_lines),
        }
    finally:
        os.close(fd)


def _plan_edits(text: str, size: int, request: dict, budget: OperationBudget) -> list[tuple[int, int, str]]:
    replacements = request.get("replacements")
    replace_all = request.get("replace_all", False)
    if type(replace_all) is not bool:
        raise ValueError("replace_all must be a boolean")
    if replacements is None:
        replacements = [{"old_text": request.get("old_text"), "new_text": request.get("new_text")}]
    else:
        if request.get("old_text") is not None or request.get("new_text") is not None or replace_all:
            raise ValueError("use either replacements or old_text/new_text with optional replace_all")
        if not isinstance(replacements, list) or not 1 <= len(replacements) <= MAX_EDIT_REPLACEMENTS:
            raise ValueError(f"replacements must contain 1 to {MAX_EDIT_REPLACEMENTS} edits")

    spans = []
    for replacement in replacements:
        budget.check()
        if not isinstance(replacement, dict) or set(replacement) != {"old_text", "new_text"}:
            raise ValueError("each replacement requires old_text and new_text")
        old_text, new_text = replacement["old_text"], replacement["new_text"]
        if not isinstance(old_text, str) or not old_text:
            raise ValueError("old_text must be a non-empty string")
        if not isinstance(new_text, str):
            raise ValueError("new_text must be a string")
        old_size = len(old_text.encode("utf-8"))
        new_size = len(new_text.encode("utf-8"))
        if max(old_size, new_size) > MAX_FILE_BYTES:
            raise ValueError("replacement text exceeds the file size limit")

        start = text.find(old_text)
        if replace_all:
            if start < 0:
                raise ValueError("old_text was not found")
            while start >= 0:
                budget.check()
                end = start + len(old_text)
                spans.append((start, end, new_text))
                size += new_size - old_size
                start = text.find(old_text, end)
        else:
            if start < 0 or text.find(old_text, start + 1) >= 0:
                raise ValueError("old_text must occur exactly once unless replace_all is true")
            spans.append((start, start + len(old_text), new_text))
            size += new_size - old_size

    if size > MAX_FILE_BYTES:
        raise ValueError("edited file exceeds the size limit")
    spans.sort()
    return spans


def _preview_edits(text: str, updated: str, digest: str, spans: list[tuple[int, int, str]]) -> dict:
    line_ends = list(accumulate(len(line) for line in text.splitlines(keepends=True)))
    changes = []
    for start, end, replacement in spans[:MAX_PREVIEW_CHANGES]:
        changes.append({
            "line": bisect_right(line_ends, start) + 1,
            "old_text": text[start:min(end, start + MAX_PREVIEW_TEXT_CHARS)],
            "new_text": replacement[:MAX_PREVIEW_TEXT_CHARS],
            "truncated": max(end - start, len(replacement)) > MAX_PREVIEW_TEXT_CHARS,
        })
    return {
        "sha256": digest,
        "result_sha256": hashlib.sha256(updated.encode("utf-8")).hexdigest(),
        "replacements": len(spans),
        "changes": changes,
        "truncated": len(spans) > MAX_PREVIEW_CHANGES or any(change["truncated"] for change in changes),
    }


def edit_at(parent: int, name: str, request: dict, budget: OperationBudget, *, preview: bool = False) -> dict:
    expected = request.get("expected_sha256")
    if not (preview and expected is None) and (not isinstance(expected, str) or not expected):
        raise ValueError("expected_sha256 must be a non-empty string")
    data, _, digest, _ = _read_at_limited(parent, name, budget, MAX_FILE_BYTES)
    if expected is not None and digest != expected:
        raise ValueError("file changed; read the current file before editing")
    text = data.decode("utf-8")
    spans = _plan_edits(text, len(data), request, budget)
    parts_after_edits = []
    offset = 0
    for start, end, replacement in spans:
        budget.check()
        if start < offset:
            raise ValueError("replacements overlap in the original file")
        parts_after_edits.extend((text[offset:start], replacement))
        offset = end
    parts_after_edits.append(text[offset:])
    updated = "".join(parts_after_edits)
    budget.check()
    if preview:
        return _preview_edits(text, updated, digest, spans)
    result = write_at(parent, name, {"text": updated, "expected_sha256": expected}, budget)
    return {"sha256": result["sha256"], "replacements": len(spans)}


def delete_at(parent: int, name: str, expected: str, budget: OperationBudget) -> dict:
    if not isinstance(expected, str) or not expected:
        raise ValueError("expected_sha256 must be a non-empty string")
    budget.check()
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if info.st_dev != os.fstat(parent).st_dev:
            raise PermissionError("nested filesystems are not allowed")
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PermissionError("only regular files with a single link are allowed")
        if info.st_size > MAX_FILE_BYTES:
            raise ValueError("file exceeds the size limit")
        data = bytearray()
        while len(data) <= MAX_FILE_BYTES:
            budget.check()
            block = os.read(fd, min(65536, MAX_FILE_BYTES + 1 - len(data)))
            if not block:
                break
            data.extend(block)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError("file exceeds the size limit")
        after_read = os.fstat(fd)
        if (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink) != (
                after_read.st_size, after_read.st_mtime_ns, after_read.st_ctime_ns, after_read.st_nlink):
            raise ValueError("file changed while preparing the deletion")
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("file changed; read the current file before deleting it")

        budget.check()
        opened = os.fstat(fd)
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (not os.path.samestat(current, opened) or current.st_nlink != 1
                or current.st_dev != os.fstat(parent).st_dev
                or (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink) != (
                    opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns, opened.st_nlink)
                or (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink) != (
                    current.st_size, current.st_mtime_ns, current.st_ctime_ns, current.st_nlink)):
            raise ValueError("file changed while preparing the deletion")
        budget.check()
        os.unlink(name, dir_fd=parent)
    finally:
        os.close(fd)
    return {"deleted": True}


def list_entries(fd: int, budget: OperationBudget) -> dict:
    def visible_names():
        with os.scandir(fd) as directory_entries:
            for count, entry in enumerate(directory_entries, 1):
                budget.check()
                if count > MAX_SCAN_ENTRIES:
                    raise ValueError("directory exceeds the scan entry limit")
                if not protected_name(entry.name):
                    yield entry.name

    names = heapq.nsmallest(MAX_ENTRIES + 1, visible_names())
    device = os.fstat(fd).st_dev
    entries = []
    for name in names[:MAX_ENTRIES]:
        budget.check()
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        kind = "blocked"
        if info.st_dev == device:
            if stat.S_ISDIR(info.st_mode):
                kind = "directory"
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                kind = "file"
        entries.append({"name": name, "kind": kind})
    budget.check()
    return {"entries": entries, "truncated": len(names) > MAX_ENTRIES}


def _walk_entries(root_fd: int, components: tuple[str, ...], budget: OperationBudget):
    """Yield safe workspace-relative entries below a directory, with bounded state."""
    root_device = os.fstat(root_fd).st_dev
    initial = "/".join(components)
    pending = [initial]
    pending_bytes = len(initial.encode("utf-8"))
    scanned = 0

    while pending:
        budget.check()
        relative_dir = pending.pop()
        pending_bytes -= len(relative_dir.encode("utf-8"))
        dir_components = parts(relative_dir) if relative_dir else ()
        with directory(root_fd, dir_components, budget) as fd:
            with os.scandir(fd) as entries:
                for entry in entries:
                    budget.check()
                    scanned += 1
                    if scanned > MAX_SCAN_ENTRIES:
                        raise ValueError("directory traversal exceeds the scan entry limit")
                    name = entry.name
                    if protected_name(name):
                        continue

                    relative = f"{relative_dir}/{name}" if relative_dir else name
                    if len(relative.encode("utf-8")) > 4096:
                        raise ValueError("workspace-relative path exceeds the size limit")
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    budget.check()
                    if info.st_dev != root_device:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        yield relative, "directory"
                        if name.casefold() not in SKIPPED_DIRECTORY_NAMES:
                            size = len(relative.encode("utf-8"))
                            if pending_bytes + size > MAX_PENDING_PATH_BYTES:
                                raise ValueError("directory traversal exceeds the memory limit")
                            pending.append(relative)
                            pending_bytes += size
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        yield relative, "file"


def _validated_relative_path(value: object) -> tuple[tuple[str, ...], str]:
    components = parts(value)  # type: ignore[arg-type]
    if not components:
        raise ValueError("a file path is required")
    relative = "/".join(components)
    if len(relative.encode("utf-8")) > 4096:
        raise ValueError("workspace-relative path exceeds the size limit")
    return components, relative


_SPLITLINE_CHARS = frozenset("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029")
_LINE_ENDING_CHARS = "\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029"


def _iter_utf8_lines(fd: int, budget: OperationBudget):
    """Decode a file incrementally and yield bounded line prefixes."""
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    current: list[str] = []
    line_length = 0
    line_too_long = False
    pending_cr = False

    def append(character: str) -> None:
        nonlocal line_length, line_too_long
        line_length += 1
        if line_length <= MAX_NOTE_PARSE_LINE_CHARS:
            current.append(character)
        else:
            line_too_long = True

    def take_line():
        nonlocal current, line_length, line_too_long
        result = ("".join(current), line_too_long)
        current = []
        line_length = 0
        line_too_long = False
        return result

    while True:
        budget.check()
        block = os.read(fd, 65536)
        if not block:
            break
        if b"\0" in block:
            raise UnicodeError("binary content")
        decoded = decoder.decode(block, final=False)
        for index, character in enumerate(decoded):
            if index % 4096 == 0:
                budget.check()
            if pending_cr:
                if character == "\n":
                    append(character)
                    yield take_line()
                    pending_cr = False
                    continue
                yield take_line()
                pending_cr = False
            if character not in _SPLITLINE_CHARS:
                append(character)
            else:
                append(character)
                if character == "\r":
                    pending_cr = True
                else:
                    yield take_line()

    tail = decoder.decode(b"", final=True)
    for index, character in enumerate(tail):
        if index % 4096 == 0:
            budget.check()
        if pending_cr:
            if character == "\n":
                append(character)
                yield take_line()
                pending_cr = False
                continue
            yield take_line()
            pending_cr = False
        if character not in _SPLITLINE_CHARS:
            append(character)
        else:
            append(character)
            if character == "\r":
                pending_cr = True
            else:
                yield take_line()
    if pending_cr or current:
        yield take_line()


def _frontmatter_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value[:MAX_FRONTMATTER_VALUE_CHARS]


def _parse_frontmatter_line(line: str, frontmatter: dict, state: dict) -> None:
    stripped = line.strip()
    active_key = state.get("active_key")
    if active_key and isinstance(frontmatter.get(active_key), list):
        match = re.fullmatch(r"[-*][ \t]+(.+)", stripped)
        if match:
            values = frontmatter[active_key]
            if len(values) < MAX_FRONTMATTER_LIST_ITEMS:
                value = _frontmatter_scalar(match.group(1))
                remaining = MAX_FRONTMATTER_TOTAL_CHARS - state["chars"]
                if value and len(value) <= remaining:
                    values.append(value)
                    state["chars"] += len(value)
            return
    match = re.fullmatch(r"([A-Za-z0-9_.-]{1,64}):(?:[ \t]*(.*))?", stripped)
    if not match:
        state["active_key"] = None
        return
    key, raw_value = match.group(1), match.group(2) or ""
    if key not in frontmatter and len(frontmatter) >= MAX_FRONTMATTER_FIELDS:
        state["active_key"] = None
        return
    remaining = MAX_FRONTMATTER_TOTAL_CHARS - state["chars"] - len(key)
    if remaining <= 0:
        state["active_key"] = None
        return
    if not raw_value.strip():
        value = []
        state["active_key"] = key
        added_chars = 0
    elif raw_value.strip().startswith("[") and raw_value.strip().endswith("]"):
        inner = raw_value.strip()[1:-1]
        items = [_frontmatter_scalar(item) for item in inner.split(",") if item.strip()]
        value = [item for item in items[:MAX_FRONTMATTER_LIST_ITEMS]
                 if item and len(item) <= MAX_FRONTMATTER_TOTAL_CHARS]
        state["active_key"] = key if value == [] else None
        added_chars = sum(len(item) for item in value)
    else:
        value = _frontmatter_scalar(raw_value)
        state["active_key"] = None
        added_chars = len(value)
    if added_chars > remaining:
        state["active_key"] = None
        return
    if key not in frontmatter:
        state["fields"] += 1
    state["chars"] += len(key) + added_chars
    frontmatter[key] = value


def _note_metadata(root_fd: int, relative: str, budget: OperationBudget,
                   max_headings: int) -> dict:
    components, relative = _validated_relative_path(relative)
    with directory(root_fd, components[:-1], budget) as parent:
        budget.check()
        fd = os.open(components[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if before.st_dev != os.fstat(parent).st_dev:
                raise PermissionError("nested filesystems are not allowed")
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise PermissionError("only regular files with a single link are allowed")

            frontmatter = {}
            frontmatter_state = {"active_key": None, "chars": 0, "fields": 0}
            frontmatter_mode = "start"
            frontmatter_bytes = 0
            headings = []
            fence = None
            total_lines = 0
            for line, too_long in _iter_utf8_lines(fd, budget):
                total_lines += 1
                content = line.rstrip(_LINE_ENDING_CHARS)
                if total_lines == 1 and content.startswith("\ufeff"):
                    content = content[1:]

                skip_heading = False
                if frontmatter_mode == "start":
                    if content.strip() == "---":
                        frontmatter_mode = "open"
                        skip_heading = True
                    else:
                        frontmatter_mode = "closed"
                elif frontmatter_mode == "open":
                    skip_heading = True
                    if content.strip() in {"---", "..."}:
                        frontmatter_mode = "closed"
                    else:
                        frontmatter_bytes += len(line.encode("utf-8"))
                        if too_long or frontmatter_bytes > MAX_FRONTMATTER_BYTES:
                            frontmatter_mode = "closed"
                        else:
                            _parse_frontmatter_line(content, frontmatter, frontmatter_state)

                if skip_heading or max_headings == 0 or len(headings) >= max_headings:
                    continue
                if fence is not None:
                    fence_char, fence_size = fence
                    if re.fullmatch(rf" {{0,3}}{re.escape(fence_char)}{{{fence_size},}}[ \t]*", content):
                        fence = None
                    continue
                opening = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", content)
                if opening:
                    fence = (opening.group(1)[0], len(opening.group(1)))
                    continue
                heading = re.match(r"^ {0,3}(#{1,3})(?:[ \t]+|$)(.*)$", content)
                if heading:
                    title = re.sub(r"[ \t]+#+[ \t]*$", "", heading.group(2)).strip()
                    headings.append(title[:MAX_HEADING_CHARS])

            after = os.fstat(fd)
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns, before.st_nlink) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_nlink):
                raise ValueError("file changed while reading")
            try:
                modified_utc = datetime.fromtimestamp(before.st_mtime, timezone.utc).isoformat().replace(
                    "+00:00", "Z")
            except (OverflowError, OSError, ValueError):
                modified_utc = None
            return {
                "path": relative,
                "size_bytes": before.st_size,
                "total_lines": total_lines,
                "modified_utc": modified_utc,
                "frontmatter": frontmatter,
                "headings": headings,
            }
        finally:
            os.close(fd)


def inspect_notes(root_fd: int, components: tuple[str, ...], request: dict,
                  budget: OperationBudget) -> dict:
    pattern = request.get("pattern", "*.md")
    if (not isinstance(pattern, str) or not pattern or len(pattern) > MAX_FIND_PATTERN_CHARS
            or sum(pattern.count(char) for char in "*?[") > 32):
        raise ValueError("pattern must be a non-empty bounded glob")
    offset = request.get("offset", 0)
    if type(offset) is not int or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    max_files = request.get("max_files", 50)
    if type(max_files) is not int or not 1 <= max_files <= 50:
        raise ValueError("max_files must be between 1 and 50")
    max_headings = request.get("max_headings", 12)
    if type(max_headings) is not int or not 0 <= max_headings <= 30:
        raise ValueError("max_headings must be between 0 and 30")

    candidates = []
    candidate_bytes = 0
    walker = _walk_entries(root_fd, components, budget)
    try:
        for relative, kind in walker:
            budget.check()
            if kind != "file":
                continue
            name = relative.rsplit("/", 1)[-1]
            if not name.casefold().endswith(".md"):
                continue
            if not (fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(name, pattern)):
                continue
            candidate_bytes += len(relative.encode("utf-8"))
            if candidate_bytes > MAX_NOTES_PATH_BYTES:
                raise ValueError("note traversal exceeds the memory limit")
            candidates.append(relative)
    finally:
        walker.close()
    candidates.sort()

    page = candidates[offset:offset + max_files]
    notes = []
    consumed = 0
    output_limited = False
    for relative in page:
        budget.check()
        try:
            item = _note_metadata(root_fd, relative, budget, max_headings)
        except (TimeoutError, InterruptedError):
            raise
        except (OSError, ValueError, UnicodeError):
            consumed += 1
            continue

        tentative_consumed = consumed + 1
        more_after = offset + tentative_consumed < len(candidates)
        preview = {"notes": notes + [item], "truncated": more_after}
        if more_after:
            preview["next_offset"] = offset + tentative_consumed
        if len(json.dumps(preview, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_NOTES_OUTPUT_BYTES:
            output_limited = True
            if consumed == 0:
                # A single oversized metadata record must not leave callers
                # stuck at the same offset forever.
                consumed += 1
            break
        notes.append(item)
        consumed += 1

    next_offset = offset + consumed
    truncated = output_limited or next_offset < len(candidates)
    result = {"notes": notes, "truncated": truncated}
    if truncated:
        result["next_offset"] = next_offset
    # Keep the final response within the same hard byte bound even when its
    # pagination fields are present.
    while len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_NOTES_OUTPUT_BYTES:
        if not notes:
            # This only occurs if the configured output limit is smaller than
            # the fixed response envelope. Preserve a forward cursor anyway.
            result = {"notes": [], "truncated": True, "next_offset": offset + max(1, consumed)}
            break
        notes.pop()
        next_offset = offset + len(notes)
        truncated = output_limited or next_offset < len(candidates)
        result = {"notes": notes, "truncated": truncated}
        if truncated:
            result["next_offset"] = next_offset
    return result


def _prefix_by_utf8_bytes(text: str, maximum: int) -> str:
    if maximum <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= maximum:
        return text
    return encoded[:maximum].decode("utf-8", errors="ignore")


def read_files_batch(root_fd: int, request: dict, budget: OperationBudget) -> dict:
    paths = request.get("paths")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 20:
        raise ValueError("paths must contain between 1 and 20 items")
    max_lines = request.get("max_lines_per_file")
    if max_lines is not None and (type(max_lines) is not int or max_lines < 1):
        raise ValueError("max_lines_per_file must be a positive integer")

    files = []
    remaining = MAX_BATCH_TEXT_BYTES
    batch_truncated = False
    for supplied_path in paths:
        budget.check()
        try:
            components, relative = _validated_relative_path(supplied_path)
        except (ValueError, PermissionError, UnicodeError, TypeError):
            files.append({"path": "[refused]", "ok": False, "error": "path refused"})
            continue

        try:
            with directory(root_fd, components[:-1], budget) as parent:
                data, _, digest, _ = _read_at_limited(parent, components[-1], budget, MAX_FILE_BYTES)
            if b"\0" in data:
                raise UnicodeError("binary content")
            text = data.decode("utf-8")
            lines = text.splitlines(keepends=True)
            total_lines = len(lines)
            file_truncated = max_lines is not None and total_lines > max_lines
            selected = "".join(lines[:max_lines]) if max_lines is not None else text
            selected_bytes = len(selected.encode("utf-8"))
            if selected_bytes > remaining:
                selected = _prefix_by_utf8_bytes(selected, remaining)
                used = len(selected.encode("utf-8"))
                remaining -= used
                file_truncated = True
                batch_truncated = True
            else:
                remaining -= selected_bytes
            files.append({
                "path": relative,
                "ok": True,
                "text": selected,
                "sha256": digest,
                "total_lines": total_lines,
                "truncated": file_truncated,
            })
        except (TimeoutError, InterruptedError):
            raise
        except (OSError, ValueError, UnicodeError):
            files.append({"path": relative, "ok": False, "error": "file could not be read"})
    return {"files": files, "truncated": batch_truncated}


def _max_results(request: dict, *, default: int, maximum: int) -> int:
    value = request.get("max_results", default)
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"max_results must be between 1 and {maximum}")
    return value


def find_entries(root_fd: int, components: tuple[str, ...], request: dict,
                 budget: OperationBudget) -> dict:
    pattern = request.get("pattern", "*")
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_FIND_PATTERN_CHARS:
        raise ValueError("pattern must be a non-empty glob of at most 256 characters")
    if sum(pattern.count(char) for char in "*?[") > 32:
        raise ValueError("pattern has too many glob operators")
    maximum = _max_results(request, default=100, maximum=MAX_FIND_RESULTS)

    matches = []
    output_bytes = 0
    truncated = False
    walker = _walk_entries(root_fd, components, budget)
    try:
        for relative, kind in walker:
            budget.check()
            name = relative.rsplit("/", 1)[-1]
            if not (fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(name, pattern)):
                continue
            if len(matches) >= maximum:
                truncated = True
                break
            item = {"path": relative, "kind": kind}
            item_bytes = len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            if output_bytes + item_bytes > MAX_FIND_OUTPUT_BYTES:
                truncated = True
                break
            matches.append(item)
            output_bytes += item_bytes
    finally:
        walker.close()
    budget.check()
    return {"matches": matches, "truncated": truncated}


def _safe_regex_work_factor(pattern: str) -> int:
    """Accept a deliberately small regex subset with bounded backtracking."""
    if not pattern or len(pattern) > MAX_REGEX_PATTERN_CHARS:
        raise ValueError("regex must be non-empty and at most 128 characters")

    index = 0
    start_anchored = pattern.startswith("^") or pattern.startswith(r"\A")
    quantifiers = 0
    work_factor = 1
    last_can_repeat = False
    while index < len(pattern):
        char = pattern[index]
        if char in "()|":
            raise ValueError("regex groups and alternation are not supported")
        if char in "*+?{}":
            raise ValueError("regex quantifier has no supported atom")

        can_repeat = True
        if char == "[":
            index += 1
            if index < len(pattern) and pattern[index] == "^":
                index += 1
            class_chars = 0
            closed = False
            while index < len(pattern):
                if pattern[index] == "\\":
                    index += 1
                    if index >= len(pattern):
                        raise ValueError("invalid regex character class")
                elif pattern[index] == "]" and class_chars > 0:
                    closed = True
                    index += 1
                    break
                class_chars += 1
                index += 1
            if not closed:
                raise ValueError("invalid regex character class")
        elif char == "\\":
            index += 1
            if index >= len(pattern):
                raise ValueError("regex cannot end with an escape")
            escaped = pattern[index]
            if escaped.isdigit() or escaped in "gk":
                raise ValueError("regex backreferences are not supported")
            if escaped in "AZbB":
                can_repeat = False
            elif escaped not in "dDsSwWnrtfv\\.^$*+?{}[]|()-":
                raise ValueError("regex escape is not supported")
            index += 1
        elif char in "^$":
            can_repeat = False
            if char == "^" and index != 0:
                raise ValueError("regex start anchor is only supported at the beginning")
            if char == "$" and index != len(pattern) - 1:
                raise ValueError("regex end anchor is only supported at the end")
            index += 1
        else:
            index += 1

        last_can_repeat = can_repeat
        if index >= len(pattern):
            continue

        quantifier = pattern[index]
        if quantifier in "*+?":
            if not last_can_repeat:
                raise ValueError("regex anchors cannot be repeated")
            quantifiers += 1
            if quantifiers > 1:
                raise ValueError("regex supports at most one quantifier")
            if quantifier in "*+":
                # With a start anchor, a single unbounded repetition can only
                # backtrack at one input offset. Without one, permit it only at
                # the end and without an end anchor so a failing line cannot
                # retry the repetition from every offset.
                suffix = pattern[index + 1:]
                if not start_anchored and suffix:
                    raise ValueError("unbounded regex repetition requires a start anchor before its suffix")
                work_factor = 1
            else:
                work_factor = 2
            index += 1
            last_can_repeat = False
        elif quantifier == "{":
            if not last_can_repeat:
                raise ValueError("regex anchors cannot be repeated")
            close = pattern.find("}", index + 1)
            spec = pattern[index + 1:close] if close >= 0 else ""
            match = re.fullmatch(r"([0-9]{1,2})(?:,([0-9]{1,2}))?", spec)
            if match is None:
                raise ValueError("regex ranges must have finite bounds no greater than 64")
            lower = int(match.group(1))
            upper = int(match.group(2) or lower)
            if lower > upper or upper > 64:
                raise ValueError("regex ranges must have finite bounds no greater than 64")
            quantifiers += 1
            if quantifiers > 1:
                raise ValueError("regex supports at most one quantifier")
            work_factor = max(1, upper)
            index = close + 1
            last_can_repeat = False

    return work_factor


def _search_regex(query: str, case_sensitive: bool) -> tuple[re.Pattern, int]:
    work_factor = _safe_regex_work_factor(query)
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        return re.compile(query, flags), work_factor
    except re.error as exc:
        raise ValueError("invalid regex pattern") from exc


def search_entries(root_fd: int, components: tuple[str, ...], request: dict,
                   budget: OperationBudget) -> dict:
    query = request.get("query")
    if not isinstance(query, str) or not query or len(query) > MAX_SEARCH_QUERY_CHARS:
        raise ValueError("query must be a non-empty string of at most 4096 characters")
    case_sensitive = request.get("case_sensitive", False)
    regex = request.get("regex", False)
    if type(case_sensitive) is not bool or type(regex) is not bool:
        raise ValueError("case_sensitive and regex must be booleans")
    maximum = _max_results(request, default=50, maximum=MAX_SEARCH_RESULTS)

    compiled = None
    regex_factor = 1
    if regex:
        compiled, regex_factor = _search_regex(query, case_sensitive)
    folded_query = query if case_sensitive or regex else query.casefold()

    matches = []
    output_bytes = 0
    regex_work = 0
    truncated = False
    stop = False
    walker = _walk_entries(root_fd, components, budget)
    try:
        for relative, kind in walker:
            if kind != "file":
                continue
            budget.check()
            try:
                data = read_workspace_file(root_fd, relative, budget)
            except ValueError as exc:
                if str(exc) == "file exceeds the size limit":
                    continue
                raise
            except (FileNotFoundError, NotADirectoryError, PermissionError):
                continue
            if b"\0" in data:
                continue
            try:
                contents = data.decode("utf-8")
            except UnicodeError:
                continue

            for line_number, line in enumerate(contents.splitlines(), 1):
                budget.check()
                if compiled is not None:
                    cost = max(1, len(line)) * len(query) * regex_factor
                    if regex_work + cost > MAX_REGEX_WORK:
                        truncated = True
                        stop = True
                        break
                    regex_work += cost
                    matched = compiled.search(line) is not None
                else:
                    haystack = line if case_sensitive else line.casefold()
                    matched = folded_query in haystack
                if not matched:
                    continue
                if len(matches) >= maximum:
                    truncated = True
                    stop = True
                    break
                item = {"path": relative, "line": line_number, "text": line[:SEARCH_PREVIEW_CHARS]}
                item_bytes = len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                if output_bytes + item_bytes > MAX_SEARCH_OUTPUT_BYTES:
                    truncated = True
                    stop = True
                    break
                matches.append(item)
                output_bytes += item_bytes
            if stop:
                break
    finally:
        walker.close()
    budget.check()
    return {"matches": matches, "truncated": truncated}


def unlink_if_same(parent: int, name: str, fd: int) -> None:
    # Keep fd open so its inode cannot be recycled during this comparison.
    # Other MCP operations honor the workspace lock. External editors do not.
    with contextlib.suppress(FileNotFoundError):
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if os.path.samestat(current, os.fstat(fd)):
            os.unlink(name, dir_fd=parent)


def write_data(fd: int, data: bytes, budget: OperationBudget) -> None:
    view = memoryview(data)
    while view:
        budget.check()
        written = os.write(fd, view[:65536])
        if not written:
            raise OSError("file write made no progress")
        view = view[written:]
    budget.check()
    os.fsync(fd)
    budget.check()


def write_at(parent: int, name: str, request: dict, budget: OperationBudget) -> dict:
    text = request.get("text")
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_FILE_BYTES:
        raise ValueError("file exceeds the size limit")
    data = text.encode("utf-8")
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file exceeds the size limit")
    expected = request.get("expected_sha256")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        old, mode = read_at(parent, name, budget)
    except FileNotFoundError:
        if expected is not None:
            raise ValueError("expected file no longer exists")
        budget.check()
        fd = os.open(name, flags, 0o600, dir_fd=parent)
        try:
            write_data(fd, data, budget)
            budget.check()
        except BaseException:
            unlink_if_same(parent, name, fd)
            raise
        finally:
            os.close(fd)
        return {"sha256": hashlib.sha256(data).hexdigest(), "created": True}

    if not isinstance(expected, str) or hashlib.sha256(old).hexdigest() != expected:
        raise ValueError("read the current file and provide its sha256 before replacing it")
    temporary = ".mcp-write-" + secrets.token_hex(12)
    budget.check()
    fd = os.open(temporary, flags, mode & 0o777, dir_fd=parent)
    try:
        write_data(fd, data, budget)
        current, _ = read_at(parent, name, budget)
        if hashlib.sha256(current).hexdigest() != expected:
            raise ValueError("file changed while preparing the write")
        budget.check()
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
    finally:
        try:
            unlink_if_same(parent, temporary, fd)
        finally:
            os.close(fd)
    return {"sha256": hashlib.sha256(data).hexdigest(), "created": False}


def _operate(root: Path, request: dict, *, acquire_lock: bool,
             cancel_event: threading.Event | None = None) -> dict:
    budget = OperationBudget(time.monotonic() + OPERATION_TIMEOUT_SECONDS, cancel_event)
    budget.check()
    action = request.get("action")
    components = () if action == "read_files_batch" else parts(request.get("path", "."))
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if acquire_lock:
            try:
                fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise BlockingIOError("workspace has an active command") from exc
        budget.check()
        if action == "read_files_batch":
            return read_files_batch(root_fd, request, budget)
        if action == "list":
            with directory(root_fd, components, budget) as fd:
                return list_entries(fd, budget)
        if action == "find":
            return find_entries(root_fd, components, request, budget)
        if action == "search":
            return search_entries(root_fd, components, request, budget)
        if action == "inspect_notes":
            return inspect_notes(root_fd, components, request, budget)
        if not components:
            raise ValueError("a file or new directory path is required")
        with directory(root_fd, components[:-1], budget) as parent:
            name = components[-1]
            if action == "read":
                ranged = request.get("start_line") is not None or request.get("end_line") is not None
                if ranged:
                    return read_ranged_at(parent, name, request, budget)
                data, _, digest, _ = _read_at_limited(parent, name, budget, MAX_FILE_BYTES)
                return read_ranged(data, request, digest=digest)
            if action == "mkdir":
                budget.check()
                os.mkdir(name, mode=0o700, dir_fd=parent)
                return {"created": True}
            if action == "write":
                return write_at(parent, name, request, budget)
            if action == "edit":
                return edit_at(parent, name, request, budget)
            if action == "preview_edit":
                return edit_at(parent, name, request, budget, preview=True)
            if action == "delete":
                return delete_at(parent, name, request.get("expected_sha256"), budget)
            raise ValueError("unknown filesystem action")
    finally:
        os.close(root_fd)


def operate(root: Path, request: dict) -> dict:
    """Serve a filesystem request while the HTTP parent holds the root lock."""
    return _operate(root, request, acquire_lock=False)


def operate_file_mode(root: Path, request: dict, *, cancel_event: threading.Event | None = None) -> dict:
    """Serve a stdio file request under the client sandbox and root lock."""
    return _operate(root, request, acquire_lock=True, cancel_event=cancel_event)


def main() -> None:
    try:
        raw = sys.stdin.buffer.read(MAX_FILE_BYTES * 8 + 1)
        if len(raw) > MAX_FILE_BYTES * 8:
            raise ValueError("request exceeds the size limit")
        request = json.loads(raw)
        result = operate(Path(request.pop("root")), request)
        print(json.dumps({"ok": True, "result": result}))
    except (OSError, ValueError, TypeError, KeyError, UnicodeError) as error:
        # No traceback, secrets, host environment, or project payloads in errors.
        message = str(error) if isinstance(error, (ValueError, PermissionError)) and not isinstance(error, OSError) else "filesystem operation refused"
        print(json.dumps({"ok": False, "error": message}))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
