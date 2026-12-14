"""Local administrator CLI for editing the private HTTP workspace allowlist."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import secrets
import signal
import stat
import subprocess
import sys
import time
from typing import Sequence

from .config import (Settings, canonical_workspace_directory, parse_settings,
                     paths_overlap, require_external_control_plane)


MAX_CONFIG_BYTES = 128 * 1024
MAX_PROCESS_RECORD_BYTES = 4096
PROCESS_RECORD = "manual-http-process.json"
TUNNEL_LABEL = "local.gemini-web-mcp.tunnel"
HTTP_LABEL = "local.gemini-web-mcp.http"
HTTP_MODULE = "gemini_local_mcp.server"
RESTART_TIMEOUT_SECONDS = 12.0
# launchctl can wait for the prepared job's 15-second ThrottleInterval.
LAUNCH_AGENT_RESTART_TIMEOUT_SECONDS = 25.0
STOP_TIMEOUT_SECONDS = 12.0
POLL_INTERVAL_SECONDS = 0.1


@dataclass(frozen=True)
class PrivateFile:
    data: bytes
    value: dict
    stat_result: os.stat_result


@dataclass(frozen=True)
class RuntimeContext:
    config: Path
    auth: Path
    state: Path
    root: Path
    runtime: Path
    settings: Settings
    config_file: PrivateFile


@dataclass(frozen=True)
class LiveHTTP:
    pid: int
    port: int
    argv: tuple[str, ...]
    identity: tuple[int, str, str]


@dataclass(frozen=True)
class LaunchAgentJob:
    pid: int | None
    state: str | None
    program: str
    argv: tuple[str, ...]


class WorkspaceError(RuntimeError):
    """Expected, user-facing refusal with no sensitive data attached."""


def _canonical_existing_file(value: str | Path, label: str) -> Path:
    raw = str(value)
    path = Path(value)
    if raw.startswith("~") or not path.is_absolute():
        raise WorkspaceError(f"{label} must be an absolute canonical path; ~ is not expanded")
    try:
        resolved = path.resolve(strict=True)
    except (FileNotFoundError, OSError, RuntimeError):
        raise WorkspaceError(f"{label} must be an existing canonical file") from None
    if resolved != path or path.is_symlink() or not path.is_file():
        raise WorkspaceError(f"{label} must be an existing canonical file")
    return path


def _canonical_existing_directory(value: str | Path, label: str) -> Path:
    raw = str(value)
    path = Path(value)
    if raw.startswith("~") or not path.is_absolute():
        raise WorkspaceError(f"{label} must be an absolute canonical directory; ~ is not expanded")
    try:
        resolved = path.resolve(strict=True)
    except (FileNotFoundError, OSError, RuntimeError):
        raise WorkspaceError(f"{label} must be an existing canonical directory") from None
    if resolved != path or path.is_symlink() or not path.is_dir():
        raise WorkspaceError(f"{label} must be an existing canonical directory")
    return path


def _private_directory(path: Path, label: str) -> None:
    info = path.stat(follow_symlinks=False)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise WorkspaceError(f"{label} must be an owner-only directory")


def _read_private_json(path: Path, label: str, max_bytes: int) -> PrivateFile:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError:
        raise WorkspaceError(f"{label} must be a private regular file") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > max_bytes):
            raise WorkspaceError(f"{label} must be owner-only, regular and at most {max_bytes} bytes")
        with os.fdopen(fd, "rb", closefd=False) as source:
            data = source.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise WorkspaceError(f"{label} is too large")
        try:
            value = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise WorkspaceError(f"{label} contains invalid JSON") from None
        if not isinstance(value, dict):
            raise WorkspaceError(f"{label} must contain a JSON object")
        return PrivateFile(data, value, info)
    finally:
        os.close(fd)


def _context(config_value: str | Path, auth_value: str | Path | None,
             state_value: str | Path | None) -> RuntimeContext:
    config = _canonical_existing_file(config_value, "config")
    root = config.parent
    _private_directory(root, "runtime root")
    auth = _canonical_existing_file(auth_value or root / "auth.json", "auth file")
    state = _canonical_existing_directory(state_value or root / "state", "state directory")
    _private_directory(state, "state directory")
    config_file = _read_private_json(config, "config", MAX_CONFIG_BYTES)
    auth_file = _read_private_json(auth, "auth file", 32 * 1024)
    required_auth = {"client_id", "client_secret", "owner_sub", "signing_key", "storage_key",
                     "allowed_client_redirect_uris"}
    if (not required_auth <= auth_file.value.keys()
            or not all(isinstance(auth_file.value.get(key), str) for key in
                       ("client_id", "client_secret", "owner_sub", "signing_key", "storage_key"))
            or not isinstance(auth_file.value.get("allowed_client_redirect_uris"), list)):
        raise WorkspaceError("workspace manager requires the remote HTTP OAuth control plane")
    try:
        settings = parse_settings(config_file.value)
        runtime = Path(sys.prefix).resolve(strict=True)
        require_external_control_plane(settings, root, auth.parent, state, root / "runtime", runtime)
    except (OSError, ValueError, RuntimeError):
        raise WorkspaceError("configuration or control-plane paths failed safety validation") from None
    return RuntimeContext(config, auth, state, root, runtime, settings, config_file)


@contextmanager
def _config_lock(root: Path):
    path = root / ".config.lock"
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        raise WorkspaceError("unable to open the private config lock") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise WorkspaceError("config lock must be an owner-only regular file")
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            raise WorkspaceError("unable to lock the private config") from None
        yield
    finally:
        os.close(fd)


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _current_file_identity(path: Path) -> tuple[int, ...]:
    try:
        info = path.stat(follow_symlinks=False)
    except OSError:
        raise WorkspaceError("private config changed during the operation") from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        raise WorkspaceError("private config changed during the operation")
    return _file_identity(info)


def _atomic_write(path: Path, payload: bytes, *, expected: tuple[int, ...] | None = None) -> None:
    parent = path.parent
    if expected is not None and _current_file_identity(path) != expected:
        raise WorkspaceError("private config changed during the operation")
    temporary = parent / ("." + path.name + "." + secrets.token_hex(12) + ".tmp")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = -1
    try:
        fd = os.open(temporary, flags, 0o600)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=True) as target:
            fd = -1
            target.write(payload)
            target.flush()
            os.fsync(target.fileno())
        if expected is not None and _current_file_identity(path) != expected:
            raise WorkspaceError("private config changed during the operation")
        os.replace(temporary, path)
        directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _json_bytes(value: dict) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _settings_after(context: RuntimeContext, data: dict) -> Settings:
    try:
        settings = parse_settings(data)
        require_external_control_plane(settings, context.root, context.auth.parent,
                                       context.state, context.root / "runtime", context.runtime)
        return settings
    except (OSError, ValueError, RuntimeError):
        raise WorkspaceError("workspace change failed configuration safety validation") from None


def _record_path(root: Path) -> Path:
    return root / PROCESS_RECORD


def _read_process_record(root: Path) -> dict | None:
    path = _record_path(root)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise WorkspaceError("manual HTTP process record cannot be checked safely") from None
    if stat.S_ISLNK(info.st_mode):
        raise WorkspaceError("manual HTTP process record must not be a symbolic link")
    record = _read_private_json(path, "manual HTTP process record", MAX_PROCESS_RECORD_BYTES).value
    allowed = {"auth_audit_enabled", "http_pid", "managed_tunnel_label", "started_at_utc"}
    if set(record) not in (allowed, allowed | {"service"}):
        raise WorkspaceError("unknown HTTP service record; refusing to signal a process")
    if (record.get("auth_audit_enabled") is not False
            or record.get("managed_tunnel_label") != TUNNEL_LABEL
            or type(record.get("http_pid")) is not int or record["http_pid"] <= 1
            or not isinstance(record.get("started_at_utc"), str)):
        raise WorkspaceError("unknown HTTP service record; refusing to signal a process")
    if "service" in record and record["service"] != "manual-http":
        raise WorkspaceError("unknown HTTP service record; refusing to signal a process")
    try:
        datetime.fromisoformat(record["started_at_utc"].replace("Z", "+00:00"))
    except ValueError:
        raise WorkspaceError("unknown HTTP service record; refusing to signal a process") from None
    return record


def _write_process_record(root: Path, pid: int) -> None:
    path = _record_path(root)
    record = {"auth_audit_enabled": False, "http_pid": pid,
              "managed_tunnel_label": TUNNEL_LABEL,
              "started_at_utc": datetime.now(timezone.utc).isoformat()}
    # The legacy record is intentionally kept at its existing four-key schema.
    # Service ownership is established from the live listener and exact command.
    existing = _read_process_record(root)
    expected = _current_file_identity(path) if existing is not None else None
    _atomic_write(path, _json_bytes(record), expected=expected)


def _lsof_path() -> str:
    candidates = ("/usr/sbin/lsof", "/usr/bin/lsof")
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise WorkspaceError("lsof is unavailable; live HTTP service cannot be verified")


def _listener_pids(port: int) -> dict[int, set[str]]:
    try:
        result = subprocess.run([_lsof_path(), "-nP", "-Fpn", f"-iTCP:{port}", "-sTCP:LISTEN"],
                                capture_output=True, text=True, timeout=4, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise WorkspaceError("live HTTP listener cannot be verified") from None
    if result.returncode not in (0, 1):
        raise WorkspaceError("live HTTP listener cannot be verified")
    found: dict[int, set[str]] = {}
    current: int | None = None
    for line in result.stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            current = int(line[1:])
            found.setdefault(current, set())
        elif line.startswith("n") and current is not None:
            found[current].add(line[1:])
    return found


def _process_identity(pid: int) -> tuple[int, str, str] | None:
    try:
        result = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "uid=", "-o", "lstart=", "-o", "command="],
                                capture_output=True, text=True, timeout=4, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise WorkspaceError("live HTTP process cannot be verified") from None
    if result.returncode != 0 or not result.stdout.strip():
        return None
    parts = result.stdout.strip().split(None, 6)
    if len(parts) < 7 or not parts[0].isdigit():
        raise WorkspaceError("live HTTP process identity is ambiguous")
    return int(parts[0]), " ".join(parts[1:6]), parts[6]


def _server_argv(context: RuntimeContext) -> tuple[str, ...]:
    return (sys.executable, "-I", "-m", HTTP_MODULE,
            "--config", str(context.config), "--auth-file", str(context.auth),
            "--state-directory", str(context.state))


def _launchctl_print(label: str) -> str | None:
    if sys.platform != "darwin":
        return None
    command = ["/bin/launchctl", "print", f"gui/{os.getuid()}/{label}"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=4, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise WorkspaceError("LaunchAgent state cannot be verified") from None
    if result.returncode == 0:
        return result.stdout
    diagnostic = (result.stdout + "\n" + result.stderr).lower()
    if any(marker in diagnostic for marker in ("could not find service", "service not found", "unknown service")):
        return None
    raise WorkspaceError("LaunchAgent state is unknown; refusing to signal a process")


def _parse_launch_agent_job(output: str) -> LaunchAgentJob:
    """Read the stable top-level fields in launchctl's human-readable print output."""
    lines = output.splitlines()
    opening = next((index for index, line in enumerate(lines) if line.rstrip().endswith("= {")), None)
    if opening is None:
        raise WorkspaceError("HTTP LaunchAgent details are ambiguous")
    base_indent = len(lines[opening]) - len(lines[opening].lstrip())
    field_indent = base_indent + 1
    fields: dict[str, list[str]] = {}
    arguments: tuple[str, ...] | None = None
    index = opening + 1
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if indent == base_indent and stripped == "}":
            break
        if indent == field_indent and " = " in stripped:
            key, value = stripped.split(" = ", 1)
            fields.setdefault(key, []).append(value)
            if key == "arguments" and value == "{":
                values: list[str] = []
                index += 1
                while index < len(lines):
                    argument_line = lines[index]
                    argument_indent = len(argument_line) - len(argument_line.lstrip())
                    if argument_indent == field_indent and argument_line.strip() == "}":
                        arguments = tuple(argument.strip() for argument in values if argument.strip())
                        break
                    if argument_indent <= field_indent:
                        raise WorkspaceError("HTTP LaunchAgent arguments are ambiguous")
                    values.append(argument_line.strip())
                    index += 1
                if arguments is None:
                    raise WorkspaceError("HTTP LaunchAgent arguments are ambiguous")
        index += 1

    for key in ("program", "state"):
        if len(fields.get(key, [])) > 1:
            raise WorkspaceError("HTTP LaunchAgent details are ambiguous")
    program_values = fields.get("program", [])
    pid_values = fields.get("pid", [])
    state_values = fields.get("state", [])
    if len(program_values) != 1 or not program_values[0] or arguments is None:
        raise WorkspaceError("HTTP LaunchAgent details are incomplete")
    if len(pid_values) > 1 or (pid_values and not pid_values[0].isdigit()):
        raise WorkspaceError("HTTP LaunchAgent process identity is ambiguous")
    pid = int(pid_values[0]) if pid_values else None
    if pid is not None and pid <= 1:
        raise WorkspaceError("HTTP LaunchAgent process identity is ambiguous")
    state = state_values[0] if state_values else None
    return LaunchAgentJob(pid, state, program_values[0], arguments)


def _http_launch_agent_job() -> LaunchAgentJob | None:
    output = _launchctl_print(HTTP_LABEL)
    return _parse_launch_agent_job(output) if output is not None else None


def _http_launch_agent_loaded() -> bool:
    return _launchctl_print(HTTP_LABEL) is not None


def _launch_agent_loaded(label: str) -> bool:
    return _launchctl_print(label) is not None


def _check_launch_agent_spec(context: RuntimeContext, job: LaunchAgentJob) -> None:
    expected = _server_argv(context)
    if job.program != expected[0] or job.argv != expected:
        raise WorkspaceError("HTTP LaunchAgent is not the expected service; refusing to signal it")


def _check_launch_agent_process(context: RuntimeContext, job: LaunchAgentJob, *,
                                allow_idle: bool = True,
                                listeners: dict[int, set[str]] | None = None) -> LiveHTTP | None:
    """Verify the loaded job and, when listening, require its PID to own the loopback socket."""
    _check_launch_agent_spec(context, job)
    if listeners is None:
        listeners = _listener_pids(context.settings.port)
    if not listeners:
        if job.pid is not None:
            identity = _process_identity(job.pid)
            if identity is not None and (identity[0] != os.getuid()
                                         or identity[2] != " ".join(_server_argv(context))):
                raise WorkspaceError("HTTP LaunchAgent PID is not the expected service")
            if identity is None and not allow_idle:
                raise WorkspaceError("HTTP LaunchAgent PID cannot be verified")
        return None
    if len(listeners) != 1:
        raise WorkspaceError("multiple processes claim the HTTP listener; refusing to signal a process")
    pid, names = next(iter(listeners.items()))
    if names != {f"127.0.0.1:{context.settings.port}"}:
        raise WorkspaceError("HTTP listener is not the expected IPv4 loopback service")
    if job.pid is None or pid != job.pid:
        raise WorkspaceError("HTTP LaunchAgent PID does not own its listener")
    identity = _process_identity(pid)
    if identity is None or identity[0] != os.getuid():
        raise WorkspaceError("HTTP listener is not owned by this user")
    argv = _server_argv(context)
    if identity[2] != " ".join(argv):
        raise WorkspaceError("HTTP listener is an unknown service; refusing to signal it")
    return LiveHTTP(pid, context.settings.port, argv, identity)


def _check_listener(context: RuntimeContext) -> LiveHTTP | None:
    _read_process_record(context.root)  # Validate known metadata, never trust its PID.
    if _http_launch_agent_loaded():
        raise WorkspaceError("HTTP LaunchAgent is loaded; use the verified LaunchAgent reload path")
    listeners = _listener_pids(context.settings.port)
    if not listeners:
        return None
    if len(listeners) != 1:
        raise WorkspaceError("multiple processes claim the HTTP listener; refusing to restart it")
    pid, names = next(iter(listeners.items()))
    if names != {f"127.0.0.1:{context.settings.port}"}:
        raise WorkspaceError("HTTP listener is not the expected IPv4 loopback service")
    identity = _process_identity(pid)
    if identity is None or identity[0] != os.getuid():
        raise WorkspaceError("HTTP listener is not owned by this user")
    argv = _server_argv(context)
    if identity[2] != " ".join(argv):
        raise WorkspaceError("HTTP listener is an unknown service; refusing to signal it")
    return LiveHTTP(pid, context.settings.port, argv, identity)


def _same_live_process(context: RuntimeContext, target: LiveHTTP, *, require_listener: bool) -> bool:
    identity = _process_identity(target.pid)
    if identity is None or identity != target.identity:
        return False
    if not require_listener:
        return True
    listeners = _listener_pids(target.port)
    names = listeners.get(target.pid)
    return names == {f"127.0.0.1:{target.port}"}


def _wait_for_launch_agent(context: RuntimeContext, *, deadline: float, previous_pid: int | None,
                           previous_identity: tuple[int, str, str] | None) -> LiveHTTP:
    while time.monotonic() < deadline:
        job = _http_launch_agent_job()
        if job is None:
            raise WorkspaceError("HTTP LaunchAgent became unloaded during restart")
        _check_launch_agent_spec(context, job)
        listeners = _listener_pids(context.settings.port)
        if listeners and (len(listeners) != 1 or next(iter(listeners.values())) !=
                          {f"127.0.0.1:{context.settings.port}"}):
            raise WorkspaceError("HTTP listener is not the expected IPv4 loopback service")
        observed_pid = next(iter(listeners), None)
        observed_identity = _process_identity(observed_pid) if observed_pid is not None else None
        if (previous_pid is not None
                and ((observed_pid == previous_pid
                      and (previous_identity is None or observed_identity == previous_identity))
                     or (job.pid == previous_pid
                         and (previous_identity is None or observed_identity == previous_identity
                              or observed_identity is None)))):
            time.sleep(POLL_INTERVAL_SECONDS)
            continue
        live = _check_launch_agent_process(context, job, listeners=listeners)
        if live is not None:
            return live
        time.sleep(POLL_INTERVAL_SECONDS)
    raise WorkspaceError("HTTP LaunchAgent did not restore its verified loopback listener")


def _kickstart_launch_agent(context: RuntimeContext) -> LiveHTTP:
    expected_config_identity = _file_identity(context.config_file.stat_result)
    if _current_file_identity(context.config) != expected_config_identity:
        raise WorkspaceError("private config changed during LaunchAgent reload")
    job = _http_launch_agent_job()
    if job is None:
        raise WorkspaceError("HTTP LaunchAgent is not loaded")
    _check_launch_agent_process(context, job)
    previous_pid = job.pid
    previous_identity = _process_identity(previous_pid) if previous_pid is not None else None
    if _current_file_identity(context.config) != expected_config_identity:
        raise WorkspaceError("private config changed during LaunchAgent reload")
    target = f"gui/{os.getuid()}/{HTTP_LABEL}"
    deadline = time.monotonic() + LAUNCH_AGENT_RESTART_TIMEOUT_SECONDS
    try:
        result = subprocess.run(["/bin/launchctl", "kickstart", "-k", target],
                                capture_output=True, text=True,
                                timeout=LAUNCH_AGENT_RESTART_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise WorkspaceError("HTTP LaunchAgent kickstart could not be verified") from None
    if result.returncode != 0:
        raise WorkspaceError("HTTP LaunchAgent kickstart failed")
    return _wait_for_launch_agent(context, deadline=deadline, previous_pid=previous_pid,
                                  previous_identity=previous_identity)


def _restart_launch_agent(context: RuntimeContext, *, previous_config: bytes | None = None,
                          published_identity: tuple[int, ...] | None = None) -> str:
    try:
        _kickstart_launch_agent(context)
        return "restarted"
    except Exception:
        if previous_config is not None:
            try:
                if published_identity is None:
                    raise WorkspaceError("published config identity is unavailable")
                _atomic_write(context.config, previous_config, expected=published_identity)
                context = _context(context.config, context.auth, context.state)
            except Exception:
                raise WorkspaceError("HTTP reload failed; config changed concurrently, so prior config was not overwritten") from None
        try:
            _kickstart_launch_agent(context)
        except Exception:
            raise WorkspaceError("HTTP reload failed; prior config was restored where possible, but LaunchAgent recovery failed") from None
        if previous_config is not None:
            raise WorkspaceError("HTTP reload failed; previous configuration and LaunchAgent service were restored") from None
        raise WorkspaceError("HTTP reload failed; LaunchAgent service recovered on retry") from None


def _stop_server(context: RuntimeContext, target: LiveHTTP) -> None:
    if not _same_live_process(context, target, require_listener=True):
        raise WorkspaceError("live HTTP service changed before restart; no process was signaled")
    try:
        os.kill(target.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except OSError:
        raise WorkspaceError("unable to stop the verified HTTP service") from None
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        identity = _process_identity(target.pid)
        if identity is None or identity != target.identity:
            break
        time.sleep(POLL_INTERVAL_SECONDS)
    else:
        # The PID is signaled only while its complete command and owner still match.
        if not _same_live_process(context, target, require_listener=False):
            raise WorkspaceError("HTTP process did not stop and its identity changed; refusing force stop")
        try:
            os.kill(target.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            raise WorkspaceError("verified HTTP service could not be stopped") from None
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        identity = _process_identity(target.pid)
        listeners = _listener_pids(target.port)
        if (identity is None or identity != target.identity) and target.pid not in listeners:
            return
        time.sleep(POLL_INTERVAL_SECONDS)
    raise WorkspaceError("verified HTTP service did not release its listener")


def _log_handle(path: Path):
    flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        raise WorkspaceError("private HTTP log cannot be opened") from None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
        os.close(fd)
        raise WorkspaceError("private HTTP log must be a private regular file")
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "ab", buffering=0)


def _spawn_server(context: RuntimeContext) -> subprocess.Popen:
    logs = context.root / "logs"
    try:
        logs.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        raise WorkspaceError("private HTTP log directory cannot be created") from None
    if logs.is_symlink() or not logs.is_dir():
        raise WorkspaceError("private HTTP log directory must be a real directory")
    _private_directory(logs, "HTTP log directory")
    argv = list(_server_argv(context))
    output = _log_handle(logs / "http.out.log")
    try:
        try:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                       cwd=context.root, close_fds=True, start_new_session=True)
        except OSError:
            raise WorkspaceError("verified HTTP service could not be started") from None
    finally:
        output.close()
    return process


def _wait_for_server(context: RuntimeContext, process: subprocess.Popen) -> LiveHTTP:
    deadline = time.monotonic() + RESTART_TIMEOUT_SECONDS
    expected = " ".join(_server_argv(context))
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        listeners = _listener_pids(context.settings.port)
        if process.pid in listeners:
            names = listeners[process.pid]
            identity = _process_identity(process.pid)
            if (names != {f"127.0.0.1:{context.settings.port}"} or identity is None
                    or identity[0] != os.getuid() or identity[2] != expected):
                raise WorkspaceError("new HTTP process did not match the expected service identity")
            return LiveHTTP(process.pid, context.settings.port, _server_argv(context), identity)
        if listeners:
            raise WorkspaceError("another process claimed the HTTP listener during restart")
        time.sleep(POLL_INTERVAL_SECONDS)
    raise WorkspaceError("new HTTP service did not become ready")


def _abort_started(context: RuntimeContext, process: subprocess.Popen | None) -> None:
    if process is None:
        return
    identity = _process_identity(process.pid)
    if identity is not None and identity[0] == os.getuid() and identity[2] == " ".join(_server_argv(context)):
        try:
            os.kill(process.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            process.wait(timeout=STOP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            identity = _process_identity(process.pid)
            if identity is not None and identity[0] == os.getuid() and identity[2] == " ".join(_server_argv(context)):
                try:
                    os.kill(process.pid, signal.SIGKILL)
                except OSError:
                    pass


def _restart_verified(context: RuntimeContext, old: LiveHTTP, *, previous_config: bytes | None = None,
                      published_identity: tuple[int, ...] | None = None) -> str:
    process: subprocess.Popen | None = None
    stopped = False
    try:
        _stop_server(context, old)
        stopped = True
        process = _spawn_server(context)
        new = _wait_for_server(context, process)
        _write_process_record(context.root, new.pid)
        return "restarted"
    except Exception:
        _abort_started(context, process)
        rollback_error = None
        if previous_config is not None:
            try:
                if published_identity is None:
                    raise WorkspaceError("published config identity is unavailable")
                _atomic_write(context.config, previous_config, expected=published_identity)
                context = _context(context.config, context.auth, context.state)
            except Exception:
                rollback_error = True
        if not stopped:
            identity = _process_identity(old.pid)
            listeners = _listener_pids(old.port)
            if identity == old.identity and old.pid in listeners:
                raise WorkspaceError("HTTP reload failed; previous service remains running") from None
            if identity == old.identity or listeners:
                raise WorkspaceError("HTTP reload failed; service identity changed and no recovery was started") from None
            stopped = True
        if rollback_error:
            raise WorkspaceError("HTTP reload failed; published config changed, so prior config was not overwritten") from None
        if _listener_pids(context.settings.port):
            _unlink_stale_record(context.root)
            raise WorkspaceError("HTTP reload failed; port is occupied by an unverified process, so recovery was not started") from None
        try:
            recovery = _spawn_server(context)
            recovered = _wait_for_server(context, recovery)
            _write_process_record(context.root, recovery.pid)
            if recovered.pid != recovery.pid:
                raise WorkspaceError("HTTP reload failed; recovery process identity changed") from None
            raise WorkspaceError("HTTP reload failed; previous configuration and service were restored") from None
        except WorkspaceError as recovery_exc:
            if "previous configuration and service were restored" in str(recovery_exc) or "prior config restore needs review" in str(recovery_exc):
                raise
            _abort_started(context, locals().get("recovery"))
            if not _listener_pids(context.settings.port):
                _unlink_stale_record(context.root)
            raise WorkspaceError("HTTP reload failed; prior config was restored where possible, but service recovery failed; run launch-http manually") from None
        except Exception:
            if not _listener_pids(context.settings.port):
                _unlink_stale_record(context.root)
            raise WorkspaceError("HTTP reload failed; prior config was restored where possible, but service recovery failed; run launch-http manually") from None


def _unlink_stale_record(root: Path) -> None:
    path = _record_path(root)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError:
        raise WorkspaceError("stale HTTP process record could not be checked safely") from None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise WorkspaceError("stale HTTP process record is not private")
    try:
        path.unlink()
        directory_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError:
        raise WorkspaceError("stale HTTP process record could not be removed") from None


def _reload(context: RuntimeContext) -> str:
    _read_process_record(context.root)
    agent = _http_launch_agent_job()
    if agent is not None:
        _check_launch_agent_process(context, agent)
        return _restart_launch_agent(context)
    target = _check_listener(context)
    if target is None:
        if _read_process_record(context.root) is not None:
            _unlink_stale_record(context.root)
        return "not_running"
    return _restart_verified(context, target)


def _workspace_rows(settings: Settings) -> list[dict]:
    return [{"id": w.id, "path": str(w.path), "access": w.access, "terminal": w.terminal,
             **({"exclude_node_modules": True} if w.exclude_node_modules else {})}
            for w in settings.workspaces]


def _status(context: RuntimeContext) -> dict:
    _read_process_record(context.root)
    agent = _http_launch_agent_job()
    if agent is not None:
        live = _check_launch_agent_process(context, agent)
        mode = "launch_agent"
    else:
        live = _check_listener(context)
        mode = "manual" if live is not None else "stopped"
    return {
        "ok": True,
        "command": "status",
        "workspaces": _workspace_rows(context.settings),
        "http": {"mode": mode, "host": "127.0.0.1", "port": context.settings.port,
                 "listening": live is not None, "pid": live.pid if live is not None else None},
        "tunnel": {"label": TUNNEL_LABEL, "loaded": _launch_agent_loaded(TUNNEL_LABEL)},
    }


def _serialize_settings(data: dict) -> bytes:
    return _json_bytes(data)


def _mutate(context: RuntimeContext, args: argparse.Namespace) -> dict:
    data = json.loads(context.config_file.data.decode("utf-8"))
    rows = data["workspaces"]
    command = args.command
    if command == "add":
        path = canonical_workspace_directory(args.path)
        if any(row["id"] == args.id for row in rows):
            raise WorkspaceError("workspace id already exists")
        if any(paths_overlap(path, Path(row["path"])) for row in rows):
            raise WorkspaceError("workspace overlaps an existing grant")
        row = {"id": args.id, "path": str(path), "access": args.access, "terminal": args.terminal}
        if args.exclude_node_modules:
            row["exclude_node_modules"] = True
        rows.append(row)
    elif command == "update":
        matches = [row for row in rows if row["id"] == args.id]
        if not matches:
            raise WorkspaceError("workspace id was not found")
        row = matches[0]
        next_access = args.access if args.access is not None else row["access"]
        if args.access == "read_only" and row["terminal"] and args.terminal is not False:
            raise WorkspaceError("explicit --no-terminal is required when changing a workspace to read_only")
        next_terminal = row["terminal"] if args.terminal is None else args.terminal
        row["access"] = next_access
        row["terminal"] = next_terminal
        if args.exclude_node_modules is True:
            row["exclude_node_modules"] = True
        elif args.exclude_node_modules is False:
            row.pop("exclude_node_modules", None)
    elif command == "remove":
        if len(rows) == 1:
            raise WorkspaceError("cannot remove the last workspace")
        next_rows = [row for row in rows if row["id"] != args.id]
        if len(next_rows) == len(rows):
            raise WorkspaceError("workspace id was not found")
        data["workspaces"] = next_rows
    else:
        raise WorkspaceError("unsupported workspace operation")

    _settings_after(context, data)
    return data


def _emit_result(command: str, settings: Settings, reload_state: str | None = None) -> None:
    result = {"ok": True, "command": command, "workspaces": _workspace_rows(settings)}
    if reload_state is not None:
        result["reload"] = reload_state
    print(json.dumps(result, ensure_ascii=False))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--auth-file", type=Path)
    parser.add_argument("--state-directory", type=Path)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("list", help="list the current explicit workspaces")
    subparsers.add_parser("status", help="show sanitized HTTP, tunnel and workspace status")
    add = subparsers.add_parser("add", help="add one explicit workspace")
    add.add_argument("path", type=Path)
    add.add_argument("--id", required=True)
    add.add_argument("--access", choices=("read_only", "read_write"), default="read_only")
    add.add_argument("--terminal", action="store_true", help="enable terminal only for read_write access")
    add.add_argument("--exclude-node-modules", action="store_true",
                     help="deny access to node_modules directories")
    add.add_argument("--reload", action="store_true", help="reload a verified manual HTTP service")
    update = subparsers.add_parser("update", help="change permissions for one workspace")
    update.add_argument("id")
    update.add_argument("--access", choices=("read_only", "read_write"))
    terminal = update.add_mutually_exclusive_group()
    terminal.add_argument("--terminal", dest="terminal", action="store_const", const=True)
    terminal.add_argument("--no-terminal", dest="terminal", action="store_const", const=False)
    update.set_defaults(terminal=None)
    update.add_argument("--exclude-node-modules", action=argparse.BooleanOptionalAction,
                        help="enable or disable the node_modules exclusion")
    update.add_argument("--reload", action="store_true", help="reload a verified manual HTTP service")
    remove = subparsers.add_parser("remove", help="remove one workspace")
    remove.add_argument("id")
    remove.add_argument("--reload", action="store_true", help="reload a verified manual HTTP service")
    subparsers.add_parser("reload", help="reload the verified manual HTTP service")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        config = _canonical_existing_file(args.config, "config")
        root = config.parent
        _private_directory(root, "runtime root")
        if args.command == "status":
            # Atomic config replacement makes this read a stable snapshot; status must not
            # create or update the administrator's config lock file.
            context = _context(config, args.auth_file, args.state_directory)
            print(json.dumps(_status(context), ensure_ascii=False))
            return 0
        with _config_lock(root):
            context = _context(config, args.auth_file, args.state_directory)
            if args.command == "list":
                print(json.dumps({"workspaces": _workspace_rows(context.settings)}, ensure_ascii=False))
                return 0
            if args.command == "reload":
                status = _reload(context)
                if status == "not_running":
                    print("HTTP service is not running; no process was started or signaled.")
                else:
                    print("HTTP service reloaded; OAuth state and the managed SSH tunnel were preserved.")
                return 0

            should_reload = bool(getattr(args, "reload", False))
            reload_mode: str | None = None
            reload_target: LaunchAgentJob | LiveHTTP | None = None
            if should_reload:
                _read_process_record(context.root)
                agent = _http_launch_agent_job()
                if agent is not None:
                    _check_launch_agent_process(context, agent)
                    reload_mode, reload_target = "launch_agent", agent
                else:
                    reload_mode, reload_target = "manual", _check_listener(context)
            data = _mutate(context, args)
            old_identity = _file_identity(context.config_file.stat_result)
            previous = context.config_file.data
            serialized = _serialize_settings(data)
            if len(serialized) > MAX_CONFIG_BYTES:
                raise WorkspaceError("updated config would exceed the private config size limit")
            _atomic_write(context.config, serialized, expected=old_identity)
            published_identity = _current_file_identity(context.config)
            try:
                updated = _context(context.config, context.auth, context.state)
            except Exception:
                _atomic_write(context.config, previous, expected=published_identity)
                raise WorkspaceError("workspace change failed after write; previous config was restored") from None
            reload_status = None
            if should_reload:
                if reload_mode == "launch_agent" and reload_target is not None:
                    reload_status = _restart_launch_agent(updated, previous_config=previous,
                                                          published_identity=published_identity)
                elif reload_mode == "manual" and isinstance(reload_target, LiveHTTP):
                    reload_status = _restart_verified(updated, reload_target,
                                                      previous_config=previous,
                                                      published_identity=published_identity)
                else:
                    reload_status = "not_running"
            _emit_result(args.command, updated.settings, reload_status)
            return 0
    except (WorkspaceError, OSError, ValueError, RuntimeError) as error:
        message = str(error)
        if not message or len(message) > 300:
            message = "operation refused by safety validation"
        print(f"workspace: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
