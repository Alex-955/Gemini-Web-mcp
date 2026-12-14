"""Authenticated loopback HTTP MCP. There is deliberately no unauthenticated mode."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import AsyncIterator, Callable, Collection
from contextlib import asynccontextmanager, contextmanager
import fcntl
from functools import partial
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import sys
import threading
from typing import Annotated
import unicodedata
from urllib.parse import urlsplit

import anyio
from cryptography.fernet import Fernet
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AuthContext, AuthProvider
from fastmcp.server.middleware import AuthMiddleware
from key_value.aio.stores.filetree import FileTreeStore
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
from pydantic import AnyUrl, BaseModel, ConfigDict, Field, ValidationError
import uvicorn

from .config import (PRODUCT_NAME, Settings, load_settings, require_external_control_plane,
                     require_macos_seatbelt)
from .remote_auth import StableGoogleProvider, _append_auth_audit
from .rpc_audit import RPCAuditMiddleware
from .worker import MAX_EDIT_REPLACEMENTS, MAX_FILE_BYTES, PROTECTED_NAMES, parts


MAX_OWNERS = 5
MAX_PRIVATE_JSON_BYTES = 32 * 1024
MAX_ALLOWED_CALLBACKS = 12
WORKSPACE_QUEUE_TIMEOUT_SECONDS = 30
MAX_WAITING_WORKSPACE_REQUESTS = 16
OFFICIAL_CALLBACK_HOSTS = frozenset({
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
})
_REQUIRED_AUTH_FIELDS = frozenset({
    "client_id", "client_secret", "owner_sub", "signing_key", "storage_key", "allowed_client_redirect_uris",
})
_AUTH_FIELDS = _REQUIRED_AUTH_FIELDS | {"extra_owner_subs"}


class EditReplacement(BaseModel):
    model_config = ConfigDict(extra="forbid")
    old_text: str
    new_text: str


type EditBatch = Annotated[list[EditReplacement], Field(min_length=1, max_length=MAX_EDIT_REPLACEMENTS)]


def validate_callbacks(values: object, *, max_count: int = 6) -> list[str]:
    if not isinstance(values, list) or not 1 <= len(values) <= max_count:
        raise ValueError(f"one to {max_count} exact Gemini callback URLs are required")
    for value in values:
        if not isinstance(value, str) or len(value) > 2048:
            raise ValueError("invalid Gemini callback URL")
        if any(char in "*%\\?#[]" or char.isspace()
               or unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value):
            raise ValueError("only complete, exact official Gemini callbacks are accepted")
        try:
            url = urlsplit(value)
        except ValueError:
            raise ValueError("invalid Gemini callback URL") from None
        if (url.scheme != "https" or url.hostname not in OFFICIAL_CALLBACK_HOSTS or url.netloc != url.hostname
                or not url.path.startswith(("/r/", "/a/")) or len(url.path) <= 3):
            raise ValueError("only complete, exact official Gemini callbacks are accepted")
        try:
            canonical = str(AnyUrl(value))
        except ValidationError:
            raise ValueError("invalid Gemini callback URL") from None
        if canonical != value:
            raise ValueError("callback URL must not require normalization")
    if len(set(values)) != len(values):
        raise ValueError("duplicate Gemini callback URL")
    return list(values)


def _valid_owner_sub(value: object) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= 255 and not any(
        char.isspace() or char in "*?[]" or unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value
    )


def _validated_owner_subs(values: Collection[str]) -> frozenset[str]:
    if not 1 <= len(values) <= MAX_OWNERS:
        raise ValueError("an allowlist of one to five owner subjects is required")
    if not all(_valid_owner_sub(value) for value in values):
        raise ValueError("owner subjects must be nonempty literal identifiers")
    allowed = frozenset(values)
    if len(allowed) != len(values):
        raise ValueError("duplicate owner subjects are not permitted")
    return allowed


def parse_owner_subs(auth: dict) -> frozenset[str]:
    if not isinstance(auth, dict) or not auth.keys() <= _AUTH_FIELDS:
        raise ValueError("unexpected private OAuth settings")
    extra = auth.get("extra_owner_subs", [])
    if not isinstance(extra, list) or len(extra) >= MAX_OWNERS:
        raise ValueError("extra_owner_subs must be a list of at most four subjects")
    return _validated_owner_subs((auth.get("owner_sub"), *extra))


def owner_check(owner_subs: str | Collection[str]):
    values = (owner_subs,) if isinstance(owner_subs, str) else owner_subs
    if not isinstance(values, Collection):
        raise ValueError("a preconfigured owner allowlist is required")
    allowed = tuple(value.encode("utf-8") for value in _validated_owner_subs(values))

    def check(context: AuthContext) -> bool:
        token = context.token
        subject = token.claims.get("sub") if token is not None else None
        if not _valid_owner_sub(subject):
            return False
        encoded = subject.encode("utf-8")
        matched = False
        for value in allowed:
            matched |= hmac.compare_digest(encoded, value)
        return matched

    return check


def _protected(root: Path) -> tuple[Path, ...]:
    # The sandbox also protects future .env files; these are explicit controls.
    return tuple(root / name for name in PROTECTED_NAMES)


def create_mcp(settings: Settings, provider: AuthProvider, owner_sub: str | Collection[str]) -> FastMCP:
    if provider is None:
        raise ValueError("HTTP MCP requires an authentication provider")
    if any(grant.terminal for grant in settings.workspaces):
        require_macos_seatbelt()
    return _create_workspace_server(settings, provider, [AuthMiddleware(auth=owner_check(owner_sub))])


def create_stdio_mcp(settings: Settings) -> FastMCP:
    """File-only stdio uses the client's existing sandbox, without reinitializing it."""
    if any(grant.exclude_node_modules for grant in settings.workspaces):
        raise ValueError("exclude_node_modules requires the HTTP sandbox")
    return _create_workspace_server(settings, None, [], file_mode=True)


class WorkspaceQueue:
    """Serialize requests sharing a workspace in this server process."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._waiting = 0

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        if self._waiting >= MAX_WAITING_WORKSPACE_REQUESTS:
            raise TimeoutError("Workspace request queue is full; retry shortly")
        self._waiting += 1
        try:
            async with asyncio.timeout(WORKSPACE_QUEUE_TIMEOUT_SECONDS):
                await self._lock.acquire()
        except TimeoutError:
            raise TimeoutError("Workspace request timed out waiting in the queue; retry shortly") from None
        finally:
            self._waiting -= 1
        try:
            yield
        finally:
            self._lock.release()


def _create_workspace_server(settings: Settings, provider: AuthProvider | None, middleware: list,
                             *, file_mode: bool = False) -> FastMCP:
    require_external_control_plane(settings)
    queues = {grant.id: WorkspaceQueue() for grant in settings.workspaces}
    mcp = FastMCP(
        PRODUCT_NAME,
        instructions=(
            "Read and edit only explicitly granted local workspaces. Use workspace IDs "
            "and relative paths. This local connection provides file operations only; "
            "there is no terminal or project-code execution. Read a file before replacing "
            "it and pass its sha256."
        ) if file_mode else (
            "Read and edit only explicitly granted local workspaces. Use workspace IDs "
            "and relative paths. File and command execution happen on the owner's Mac. "
            "Terminal networking is disabled. Read a file before editing or deleting it and pass its sha256. "
            "Use the read-only Git tools for repository status, diffs and history."
        ),
        version="0.1.0",
        auth=provider,
        middleware=middleware,
        mask_error_details=True,
        strict_input_validation=True,
        tasks=False,
    )

    async def filesystem(workspace: str, action: str, path: str, **payload) -> dict:
        try:
            grant = settings.workspace(workspace, write=action in {"write", "mkdir", "edit", "delete"})
            parts(path)
            request = {"action": action, "path": path, **payload}
            async with queues[grant.id].slot():
                if file_mode:
                    # The native client retains its OS sandbox.
                    return await run_file_operation(grant.path, request)
                from .sandbox import WORKER_PATH, run_command

                result = await _run_in_thread(
                    run_command,
                    grant.path,
                    [sys.executable, "-I", str(WORKER_PATH)],
                    timeout_seconds=15,
                    max_output_bytes=MAX_FILE_BYTES * 8,
                    input_text=json.dumps({"root": str(grant.path), **request}),
                    protected_paths=_protected(grant.path),
                    exclude_node_modules=grant.exclude_node_modules,
                )
            return decode_worker_result(result)
        except (OSError, ValueError, RuntimeError) as error:
            raise ToolError("Local operation refused: " + str(error)) from None

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def list_workspaces() -> dict:
        """List the owner's explicitly granted workspace IDs and permissions."""
        return {"workspaces": [{"id": w.id, "access": w.access, "terminal": w.terminal and not file_mode,
                                **({"exclude_node_modules": True} if w.exclude_node_modules else {})}
                               for w in settings.workspaces]}

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def list_directory(workspace: str, path: str = ".") -> dict:
        """List at most 200 entries at a relative directory inside one workspace."""
        return await filesystem(workspace, "list", path)

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def read_file(workspace: str, path: str, start_line: int | None = None,
                        end_line: int | None = None) -> dict:
        """Read a UTF-8 file or an inclusive 1-based line range, with the whole-file sha256."""
        return await filesystem(workspace, "read", path, start_line=start_line, end_line=end_line)

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def inspect_notes(workspace: str, path: str = ".", pattern: str = "*.md", offset: int = 0,
                            max_files: int = 50, max_headings: int = 12) -> dict:
        """Inspect a page of Markdown notes for metadata, frontmatter and headings."""
        return await filesystem(workspace, "inspect_notes", path, pattern=pattern, offset=offset,
                                max_files=max_files, max_headings=max_headings)

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def read_files_batch(workspace: str, paths: list[str], max_lines_per_file: int | None = None) -> dict:
        """Read up to 20 UTF-8 files, optionally limiting the lines returned for each file."""
        return await filesystem(workspace, "read_files_batch", ".", paths=paths,
                                max_lines_per_file=max_lines_per_file)

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def find_files(workspace: str, pattern: str = "*", path: str = ".", max_results: int = 100) -> dict:
        """Find files and directories by a glob matched against a name or a relative path."""
        return await filesystem(workspace, "find", path, pattern=pattern, max_results=max_results)

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def search_text(workspace: str, query: str, path: str = ".", case_sensitive: bool = False,
                          regex: bool = False, max_results: int = 50) -> dict:
        """Search UTF-8 project files for text or a bounded regular expression and return matching lines."""
        return await filesystem(workspace, "search", path, query=query, case_sensitive=case_sensitive,
                                regex=regex, max_results=max_results)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False})
    async def write_file(workspace: str, path: str, text: str, expected_sha256: str | None = None) -> dict:
        """Create a UTF-8 file, or replace one after reading it and supplying its current sha256."""
        return await filesystem(workspace, "write", path, text=text, expected_sha256=expected_sha256)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False})
    async def edit_file(workspace: str, path: str, expected_sha256: str, old_text: str | None = None,
                        new_text: str | None = None, replace_all: bool = False,
                        replacements: EditBatch | None = None) -> dict:
        """Atomically replace exact text using the current or previewed whole-file SHA-256.

        Supply old_text/new_text for a single edit, or replacements for a batch. Each batch match
        must be unique and non-overlapping in the original file. replace_all applies to a single edit.
        """
        return await filesystem(workspace, "edit", path, expected_sha256=expected_sha256,
                                old_text=old_text, new_text=new_text, replace_all=replace_all,
                                replacements=[item.model_dump() for item in replacements]
                                if replacements is not None else None)

    @mcp.tool(annotations={"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False})
    async def preview_edit_file(workspace: str, path: str, expected_sha256: str | None = None,
                                old_text: str | None = None, new_text: str | None = None,
                                replace_all: bool = False, replacements: EditBatch | None = None) -> dict:
        """Show matching lines, before/after excerpts and SHA-256 values without saving the file.

        Accepts the same replacement arguments as edit_file. Use the returned sha256 as
        expected_sha256 to apply the previewed edits.
        """
        return await filesystem(workspace, "preview_edit", path, expected_sha256=expected_sha256,
                                old_text=old_text, new_text=new_text, replace_all=replace_all,
                                replacements=[item.model_dump() for item in replacements]
                                if replacements is not None else None)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False})
    async def delete_file(workspace: str, path: str, expected_sha256: str) -> dict:
        """Delete one regular file when its current sha256 matches the value returned by read_file."""
        return await filesystem(workspace, "delete", path, expected_sha256=expected_sha256)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False})
    async def create_directory(workspace: str, path: str) -> dict:
        """Create one new relative directory in a writable workspace; parents must exist."""
        return await filesystem(workspace, "mkdir", path)

    async def run_terminal(workspace: str, argv: list[str], timeout_seconds: int = 15) -> dict:
        """Run a command on this Mac inside the chosen workspace's filesystem and network sandbox.

        Pass an argument list such as ["/bin/pwd"]. For shell syntax explicitly pass
        ["/bin/sh", "-c", "..."]; the shell and every child retain the same sandbox.
        Output is capped. The command cannot use the host's credentials or network.
        """
        from .sandbox import run_command

        try:
            grant = settings.workspace(workspace, write=True)
            if not grant.terminal:
                raise PermissionError("terminal is disabled for this workspace")
            if (not argv or len(argv) > 128 or not all(isinstance(a, str) and "\0" not in a for a in argv)
                    or sum(len(a) for a in argv) > 8192):
                raise ValueError("invalid command argument list")
            if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 30:
                raise ValueError("timeout must be between 1 and 30 seconds")
            async with queues[grant.id].slot():
                return await _run_in_thread(run_command, grant.path, argv,
                                            timeout_seconds=timeout_seconds,
                                            protected_paths=_protected(grant.path))
        except (OSError, ValueError, RuntimeError) as error:
            raise ToolError("Local command refused: " + str(error)) from None

    if not file_mode:
        mcp.tool(run_terminal, annotations={"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False})
        _register_git_tools(mcp, settings, queues)
    return mcp


def _register_git_tools(mcp: FastMCP, settings: Settings, queues: dict[str, WorkspaceQueue]) -> None:
    from . import git_tools

    readonly = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}

    async def invoke(workspace, operation, **options):
        try:
            grant = settings.workspace(workspace)
            async with queues[grant.id].slot():
                return await _run_in_thread(operation, grant.path,
                                            exclude_node_modules=grant.exclude_node_modules, **options)
        except (OSError, ValueError, RuntimeError) as error:
            raise ToolError("Git operation refused: " + str(error)) from None

    @mcp.tool(annotations=readonly)
    async def git_status(workspace: str) -> dict:
        """Show the branch and visible tracked or untracked changes in a workspace Git repository."""
        return await invoke(workspace, git_tools.git_status)

    @mcp.tool(annotations=readonly)
    async def git_diff(workspace: str, staged: bool = False, path: str | None = None) -> dict:
        """Show unstaged changes or the staged diff, optionally for a workspace-relative path."""
        return await invoke(workspace, git_tools.git_diff, staged=staged, path=path)

    @mcp.tool(annotations=readonly)
    async def git_log(workspace: str, limit: int = 10) -> dict:
        """Show recent Git commits with their authors, dates and subjects. Limit: 1 to 30."""
        return await invoke(workspace, git_tools.git_log, limit=limit)


async def _run_in_thread[T](operation: Callable[..., T], /, *args, cancellation: threading.Event | None = None,
                            **kwargs) -> T:
    """Keep the workspace slot through worker cleanup, including on cancellation."""
    task = asyncio.create_task(asyncio.to_thread(operation, *args, **kwargs))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        if cancellation is not None:
            cancellation.set()
        # Don't release the queue slot while the worker still holds the OS lock.
        with anyio.CancelScope(shield=True):
            while not task.done():
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    continue
                except Exception:
                    break
            try:
                task.result()
            except (Exception, asyncio.CancelledError):
                pass
        raise


async def run_file_operation(root: Path, request: dict) -> dict:
    """Propagate MCP cancellation to the bounded file operation and await cleanup."""
    from .worker import operate_file_mode

    cancelled = threading.Event()
    return await _run_in_thread(operate_file_mode, root, request, cancel_event=cancelled, cancellation=cancelled)


def decode_worker_result(result: dict) -> dict:
    """Report runtime failures without parsing empty output or echoing payloads."""
    if result["timed_out"] or result["truncated"]:
        raise ValueError("filesystem operation exceeded its resource limit")
    code = result["exit_code"]
    output = result["stdout"]
    if not output.strip():
        if "sandbox_apply" in result.get("stderr", ""):
            raise ValueError(f"macOS refused worker sandbox initialization (exit {code})")
        raise ValueError(f"filesystem worker returned no result (exit {code})")
    try:
        decoded = json.loads(output)
    except json.JSONDecodeError:
        raise ValueError(f"filesystem worker returned an invalid result (exit {code})") from None
    if not isinstance(decoded, dict) or type(decoded.get("ok")) is not bool:
        raise ValueError(f"filesystem worker returned an invalid result (exit {code})")
    if code != 0 or not decoded["ok"]:
        message = decoded.get("error")
        raise ValueError(message if isinstance(message, str) and len(message) <= 300 else "filesystem operation refused")
    if not isinstance(decoded.get("result"), dict):
        raise ValueError(f"filesystem worker returned an invalid result (exit {code})")
    return decoded["result"]


def secure_json(path: Path, *, expected_sha256: str | None = None) -> dict:
    """Read a private JSON file, optionally verifying the exact bytes parsed."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > MAX_PRIVATE_JSON_BYTES):
            raise ValueError("auth file must be owner-only, regular and at most 32 KiB")
        with os.fdopen(fd, "rb", closefd=False) as source:
            encoded = source.read(MAX_PRIVATE_JSON_BYTES + 1)
        if len(encoded) > MAX_PRIVATE_JSON_BYTES:
            raise ValueError("private JSON must be at most 32 KiB")
        if expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or not expected_sha256.isascii()
            or not hmac.compare_digest(expected_sha256, hashlib.sha256(encoded).hexdigest())
        ):
            raise ValueError("inspect the exact callback locally and pass the matching --sha256")
        return json.loads(encoded.decode("utf-8"))
    finally:
        os.close(fd)


def google_provider(settings: Settings, auth_file: Path, state_directory: Path, *,
                    auth_audit_file: Path | None = None) -> tuple[StableGoogleProvider, frozenset[str]]:
    require_external_control_plane(settings, auth_file.parent, state_directory)
    if auth_audit_file is not None:
        require_external_control_plane(settings, auth_audit_file.parent)
        parent = auth_audit_file.parent
        if (not auth_audit_file.is_absolute() or parent.is_symlink() or not parent.is_dir()
                or parent.stat().st_uid != os.getuid() or stat.S_IMODE(parent.stat().st_mode) != 0o700):
            raise ValueError("auth audit requires an owner-only directory outside the workspaces")
    if state_directory.is_symlink() or not state_directory.is_dir():
        raise ValueError("create a private auth-state directory outside the workspaces first")
    info = state_directory.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("auth state directory must be owned by the current user with mode 0700")
    auth = secure_json(auth_file)
    if not isinstance(auth, dict) or not _REQUIRED_AUTH_FIELDS <= auth.keys() <= _AUTH_FIELDS:
        raise ValueError("missing or unexpected private OAuth settings")
    allowed_owners = parse_owner_subs(auth)
    if not all(isinstance(auth[k], str) and auth[k] for k in ("client_id", "client_secret", "signing_key", "storage_key")):
        raise ValueError("missing private OAuth settings")
    if len(auth["signing_key"]) < 40:
        raise ValueError("use a persistent random signing key with at least 40 characters")
    callbacks = validate_callbacks(auth["allowed_client_redirect_uris"], max_count=MAX_ALLOWED_CALLBACKS)
    encrypted_store = FernetEncryptionWrapper(
        key_value=FileTreeStore(data_directory=state_directory / "oauth"),
        fernet=Fernet(auth["storage_key"].encode("ascii")),
        raise_on_decryption_error=True,
    )
    provider = StableGoogleProvider(
        client_id=auth["client_id"], client_secret=auth["client_secret"],
        base_url=settings.public_url, required_scopes=["openid"], valid_scopes=["openid"],
        allowed_client_redirect_uris=callbacks, client_storage=encrypted_store,
        jwt_signing_key=auth["signing_key"], require_authorization_consent=True,
        fastmcp_access_token_expiry_seconds=3600, enable_cimd=False,
        token_verification_max_attempts=3,
        token_verification_cache_seconds=300.0,
        auth_audit_file=auth_audit_file,
    )
    return provider, allowed_owners


@contextmanager
def exclusive_state(state_directory: Path):
    """The encrypted OAuth store is owned by one process, including refresh/revoke."""
    fd = os.open(state_directory / ".server.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--auth-file", type=Path, required=True)
    parser.add_argument("--state-directory", type=Path, required=True)
    parser.add_argument("--auth-audit-file", type=Path,
                        help="optional private structural OAuth and MCP diagnostics")
    args = parser.parse_args()
    os.umask(0o077)
    settings = load_settings(args.config)
    try:
        # HTTP file and Git operations also use Seatbelt with terminal turned off.
        require_macos_seatbelt()
        require_external_control_plane(settings, args.config.parent)
    except (RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    provider, allowed_owners = google_provider(settings, args.auth_file, args.state_directory,
                                              auth_audit_file=args.auth_audit_file)
    mcp = create_mcp(settings, provider, allowed_owners)
    hostname = urlsplit(settings.public_url).hostname
    app = mcp.http_app(path="/mcp", json_response=True, stateless_http=True, host_origin_protection=True,
                       allowed_hosts=["127.0.0.1", "localhost", hostname],
                       allowed_origins=[settings.public_url, "https://gemini.google.com"])
    if args.auth_audit_file is not None:
        app = RPCAuditMiddleware(app, partial(_append_auth_audit, args.auth_audit_file))
    with exclusive_state(args.state_directory):
        uvicorn.run(app, host=settings.host, port=settings.port, proxy_headers=False,
                    access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
