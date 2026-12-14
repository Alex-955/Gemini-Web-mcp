"""Explicit workspace grants; client arguments cannot add or widen a grant."""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


PRODUCT_NAME = "Gemini Web MCP"
SEATBELT_EXECUTABLE = Path("/usr/bin/sandbox-exec")


def require_macos_seatbelt() -> None:
    """Fail clearly when an operation depends on the macOS sandbox."""
    if (sys.platform != "darwin" or not SEATBELT_EXECUTABLE.is_file()
            or not os.access(SEATBELT_EXECUTABLE, os.X_OK)):
        raise RuntimeError("This operation requires macOS Seatbelt (/usr/bin/sandbox-exec). "
                           "Linux and Windows local host support is planned.")


@dataclass(frozen=True)
class Workspace:
    id: str
    path: Path
    access: str = "read_only"
    terminal: bool = False
    exclude_node_modules: bool = False


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    public_url: str
    workspaces: tuple[Workspace, ...]

    def workspace(self, name: str, *, write: bool = False) -> Workspace:
        for item in self.workspaces:
            if item.id == name:
                if write and item.access != "read_write":
                    raise PermissionError("workspace is read-only")
                return item
        raise PermissionError("workspace is not granted")


_PROTECTED_SYSTEM_TREES = tuple(Path(value) for value in (
    "/System", "/Library", "/Applications", "/usr", "/bin", "/sbin", "/etc",
    "/private/etc", "/private/var/db", "/private/var/root", "/var/db", "/var/root",
    "/boot", "/dev", "/proc", "/root", "/run", "/sys", "/var/lib", "/var/log",
)) + (Path("/System/Volumes/Data"),)

_PROTECTED_HOME_PATHS = (
    ".ssh", ".aws", ".gnupg", ".config/gcloud", ".config/gh", ".config/cloudflared",
    ".azure", ".cloudflared", ".docker", ".kube", ".netrc", ".npmrc",
    "Library/LaunchAgents", "Library/Keychains",
)


def _resolved(path: Path, *, strict: bool = False) -> Path:
    """Resolve a path for containment checks, including existing case aliases."""
    try:
        return path.resolve(strict=strict)
    except (OSError, RuntimeError):
        raise ValueError("path must be a canonical existing path") from None


def _is_within(path: Path, parent: Path) -> bool:
    """Filesystem-aware containment, including case-insensitive aliases."""
    candidate = _resolved(path)
    root = _resolved(parent)
    if candidate == root or candidate.is_relative_to(root):
        return True

    # realpath normally canonicalizes case on macOS. samefile covers volumes
    # whose path spelling still preserves a case-insensitive alias.
    current = candidate if candidate.is_dir() else candidate.parent
    while True:
        try:
            if current.samefile(root):
                return True
        except (FileNotFoundError, OSError):
            pass
        if current == current.parent:
            return False
        current = current.parent


def paths_overlap(left: Path, right: Path) -> bool:
    """Return whether two paths or directory trees overlap on this filesystem."""
    return _is_within(left, right) or _is_within(right, left)


def canonical_workspace_directory(value: str | Path) -> Path:
    """Validate one existing workspace root without expanding shorthand paths."""
    raw = str(value)
    path = Path(value)
    if raw.startswith("~") or not path.is_absolute():
        raise ValueError("workspace must be an absolute canonical directory; ~ is not expanded")
    try:
        resolved = path.resolve(strict=True)
    except (FileNotFoundError, OSError, RuntimeError):
        raise ValueError("workspace must be an existing canonical directory") from None
    if resolved != path or not path.is_dir():
        raise ValueError("workspace must be an existing canonical directory")

    # These roots have safe descendants (user projects and private temporary
    # fixtures), so reject only the root itself and ancestors that would expose
    # it. The system trees below have no grantable descendants.
    home = Path.home()
    broad_roots = (Path("/"), Path("/Users"), Path("/home"), home)
    for protected in broad_roots:
        if _is_within(protected, path):
            raise ValueError("grant a project directory, not a system or home directory")
    for protected in _PROTECTED_SYSTEM_TREES:
        # A workspace cannot be a protected tree, a child of one, or an
        # ancestor that would expose one. Keep /private/tmp available to tests.
        if paths_overlap(path, protected):
            raise ValueError("grant a project directory, not a system or home directory")
    if any(paths_overlap(path, home / protected) for protected in _PROTECTED_HOME_PATHS):
        raise ValueError("workspace overlaps a protected credential or user service path")
    return path


def parse_settings(data: dict) -> Settings:
    if set(data) != {"host", "port", "public_url", "workspaces"}:
        raise ValueError("unexpected or missing configuration fields")
    if data["host"] != "127.0.0.1":
        raise ValueError("the service must bind to IPv4 loopback")
    if type(data["port"]) is not int or not 1024 <= data["port"] <= 65535:
        raise ValueError("invalid loopback port")
    url = urlsplit(data["public_url"])
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment or url.port):
        raise ValueError("public_url must be an HTTPS origin on port 443")
    if not isinstance(data["workspaces"], list) or not data["workspaces"]:
        raise ValueError("at least one explicit workspace is required")
    grants: list[Workspace] = []
    for row in data["workspaces"]:
        required = {"id", "path", "access", "terminal"}
        if not isinstance(row, dict) or not required <= row.keys() <= required | {"exclude_node_modules"}:
            raise ValueError("invalid workspace fields")
        if not isinstance(row["id"], str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", row["id"]):
            raise ValueError("invalid workspace id")
        if not isinstance(row["path"], str):
            raise ValueError("workspace path must be an absolute path")
        path = canonical_workspace_directory(row["path"])
        if row["access"] not in {"read_only", "read_write"} or type(row["terminal"]) is not bool:
            raise ValueError("invalid workspace access")
        if row["terminal"] and row["access"] != "read_write":
            raise ValueError("terminal access requires a read_write workspace")
        exclude_node_modules = row.get("exclude_node_modules", False)
        if type(exclude_node_modules) is not bool:
            raise ValueError("exclude_node_modules must be a boolean")
        if exclude_node_modules and row["terminal"]:
            raise ValueError("exclude_node_modules requires terminal access to be disabled")
        if exclude_node_modules and any(part.casefold() == "node_modules" for part in path.parts):
            raise ValueError("exclude_node_modules requires a workspace outside node_modules")
        for prior in grants:
            if row["id"] == prior.id or paths_overlap(path, prior.path):
                raise ValueError("workspace ids must be unique and directories must not overlap")
        grants.append(Workspace(row["id"], path, row["access"], row["terminal"], exclude_node_modules))
    return Settings(data["host"], data["port"], data["public_url"].rstrip("/"), tuple(grants))


def load_settings(path: Path) -> Settings:
    return parse_settings(json.loads(path.read_text(encoding="utf-8")))


def require_external_control_plane(settings: Settings, *paths: Path) -> None:
    """Keep grants disjoint from installed code, configuration and authorization state."""
    controls = (Path(__file__).parent, Path(sys.prefix), *paths)
    for item in controls:
        if any(paths_overlap(Path(item), grant.path) for grant in settings.workspaces):
            raise ValueError("install runtime, configuration and auth state outside every granted workspace")
