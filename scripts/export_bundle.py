#!/usr/bin/env python3
"""Export a portable, source-only tarball into the ignored dist/ directory."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile
import gzip


ROOT_FILES = (
    "pyproject.toml", "uv.lock", "config.example.json", ".gitignore", "LICENSE",
    "README.md", "README.en.md", "AGENT_GUIDE.md", "AGENT_GUIDE.en.md",
)
SCRIPT_FILES = (
    "scripts/install_local.py", "scripts/export_bundle.py",
    "scripts/local_validate.py", "scripts/prepare_remote.py",
)
ARCHIVE_NAME = "gemini-web-mcp-source.tar.gz"


def _read_regular(project: Path, path: Path) -> bytes:
    """Open through verified directory descriptors to avoid following a replaced path."""
    relative = path.relative_to(project)
    parents = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(project, parents)
    try:
        for part in relative.parts[:-1]:
            child = os.open(part, parents, dir_fd=directory)
            os.close(directory)
            directory = child
        file = os.open(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(file, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"refusing to export a non-regular file: {relative}")
            if info.st_nlink != 1:
                raise ValueError(f"refusing to export a hard-linked file: {relative}")
            data = source.read()
            if os.fstat(source.fileno()).st_nlink != 1:
                raise ValueError(f"bundle input links changed during export: {relative}")
            return data
    except OSError as exc:
        raise ValueError(f"required bundle input is missing or contains a symbolic link: {relative}") from exc
    finally:
        os.close(directory)


def _walk_source_tree(project: Path, relative_root: str, suffix: str) -> list[Path]:
    root = project / relative_root
    current = project
    for part in PurePosixPath(relative_root).parts[:-1]:
        current = current / part
        try:
            parent_info = current.lstat()
        except FileNotFoundError:
            return []
        if stat.S_ISLNK(parent_info.st_mode):
            raise ValueError(f"refusing a symbolic link in bundle path: {current.relative_to(project).as_posix()}")
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ValueError(f"refusing a non-directory in bundle path: {current.relative_to(project).as_posix()}")
    try:
        info = root.lstat()
    except FileNotFoundError:
        return []
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"refusing a symbolic link or non-directory: {relative_root}")
    found: list[Path] = []

    def visit(directory: Path) -> None:
        for child in sorted(directory.iterdir(), key=lambda item: item.name):
            info = child.lstat()
            relative = child.relative_to(project).as_posix()
            if stat.S_ISLNK(info.st_mode):
                raise ValueError(f"refusing to export a symbolic link: {relative}")
            if stat.S_ISDIR(info.st_mode):
                if child.name != "__pycache__":
                    visit(child)
            elif not stat.S_ISREG(info.st_mode):
                raise ValueError(f"refusing to export a non-regular file: {relative}")
            elif child.suffix == suffix and not any(part.startswith(".") for part in child.relative_to(root).parts):
                found.append(child)

    visit(root)
    return found


def _portable_config(raw: bytes) -> bytes:
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict) or set(data) != {"host", "port", "public_url", "workspaces"}:
        raise ValueError("config.example.json has unexpected or missing fields")
    if not isinstance(data["workspaces"], list) or not data["workspaces"]:
        raise ValueError("config.example.json must contain at least one workspace")
    data["public_url"] = "https://mcp.example.invalid"
    if len(data["workspaces"]) != 1:
        raise ValueError("the portable template must declare one workspace")
    for workspace in data["workspaces"]:
        if not isinstance(workspace, dict) or set(workspace) != {"id", "path", "access", "terminal"}:
            raise ValueError("config.example.json has invalid workspace fields")
        workspace["id"] = "demo-project"
        workspace["path"] = "/absolute/path/to/approved-project"
        workspace["terminal"] = False
        workspace["access"] = "read_only"
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _portable_text(project: Path, raw: bytes) -> bytes:
    try:
        value = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    project_path = str(project)
    value = value.replace(project_path, "<project-directory>")
    home = str(Path.home())
    if home and home != "/":
        value = value.replace(home, "<home-directory>")
    return value.encode("utf-8")


def _collect(project: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for relative in ROOT_FILES + SCRIPT_FILES:
        source = project / relative
        content = _read_regular(project, source)
        if relative == "config.example.json":
            content = _portable_config(content)
        elif relative != "scripts/export_bundle.py":
            content = _portable_text(project, content)
        files[relative] = content

    for relative_root, suffix in (("src/gemini_local_mcp", ".py"), ("tests", ".py"), ("docs", ".md")):
        for source in _walk_source_tree(project, relative_root, suffix):
            relative = source.relative_to(project).as_posix()
            if relative_root == "tests" and not source.name.startswith("test_"):
                continue
            content = _portable_text(project, _read_regular(project, source))
            files[relative] = content
    return files


def _destination(project: Path, destination: Path | None) -> Path:
    dist = project / "dist"
    if os.path.lexists(dist) and (dist.is_symlink() or not dist.is_dir()):
        raise ValueError("dist must be a real directory")
    dist.mkdir(mode=0o700, exist_ok=True)
    dist = dist.resolve(strict=True)
    target = dist / ARCHIVE_NAME if destination is None else destination
    if not target.is_absolute():
        target = dist / target
    if target.parent != dist:
        raise ValueError("bundle archive must be written directly inside this project's dist directory")
    if target != target.resolve():
        raise ValueError("bundle destination must be canonical")
    if os.path.lexists(target):
        raise FileExistsError("refusing to replace an existing bundle archive")
    return target


def export_bundle(project: Path, destination: Path | None = None) -> dict:
    project = project.resolve(strict=True)
    if not project.is_dir():
        raise ValueError("project must be a directory")
    payload = _collect(project)
    manifest = "".join(f"{hashlib.sha256(content).hexdigest()}  {name}\n"
                       for name, content in sorted(payload.items()))
    payload["MANIFEST.sha256"] = manifest.encode("ascii")
    archive = _destination(project, destination)

    # Fixed tar metadata and an empty gzip filename keep machine paths out of headers.
    with archive.open("xb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name, content in sorted(payload.items()):
                    member_name = PurePosixPath(name).as_posix()
                    info = tarfile.TarInfo(member_name)
                    info.size = len(content)
                    info.mode = 0o644
                    info.mtime = 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    tar.addfile(info, io.BytesIO(content))

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    return {"archive": str(archive), "members": len(payload), "sha256": digest}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help=f"archive filename inside dist/ (default: {ARCHIVE_NAME})")
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    print(json.dumps(export_bundle(project, args.output), ensure_ascii=False))


if __name__ == "__main__":
    main()
