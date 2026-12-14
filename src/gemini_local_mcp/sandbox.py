"""Run project commands under a deny-by-default macOS Seatbelt profile.

The Mac owner and local system services are trusted. A scan rejects existing
multiply-linked files, nested mounts, and special files, then the kernel prohibits
creating hardlinks. A trusted local editor must not insert a hardlink, socket,
or mount during an invocation. Runtime installations are trusted read-only input.
"""

from __future__ import annotations

import fcntl
import json
import os
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path

from .config import SEATBELT_EXECUTABLE, require_macos_seatbelt


MAX_PREFLIGHT_ENTRIES = 100_000
REAP_GRACE_SECONDS = 1
SCRATCH_CLEANUP_SECONDS = 5
WORKER_PATH = Path(__file__).resolve().with_name("worker.py")


class SandboxUnavailable(RuntimeError):
    """The requested workspace cannot be safely exposed to a command."""


def _protected_name(name: str) -> bool:
    folded = name.casefold()
    return folded in {".git", ".venv"} or folded.startswith(".env")


def _require_preflight_time(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise SandboxUnavailable("Workspace preflight exceeded the command deadline")


def _is_node_modules(name: str) -> bool:
    # Match exactly the ASCII case variants denied by the Seatbelt rule.
    return name.isascii() and name.lower() == "node_modules"


def _deny_node_modules(root: Path) -> str:
    return (
        "(deny file-read* file-write* (require-all (subpath "
        + json.dumps(str(root), ensure_ascii=False)
        + ') (regex #"/[Nn][Oo][Dd][Ee]_[Mm][Oo][Dd][Uu][Ll][Ee][Ss](/|$)")))'
    )


def _check_tree(root: Path, protected: set[Path], deadline: float, *, exclude_node_modules: bool = False) -> None:
    device = root.stat().st_dev
    directories = [root]
    entry_count = 0
    while directories:
        _require_preflight_time(deadline)
        with os.scandir(directories.pop()) as entries:
            for entry in entries:
                _require_preflight_time(deadline)
                entry_count += 1
                if entry_count > MAX_PREFLIGHT_ENTRIES:
                    raise SandboxUnavailable(
                        f"Workspace preflight exceeds the {MAX_PREFLIGHT_ENTRIES} entry limit"
                    )
                path = Path(entry.path)
                if (_protected_name(entry.name) or path in protected
                        or (exclude_node_modules and _is_node_modules(entry.name))):
                    continue
                info = entry.stat(follow_symlinks=False)
                if info.st_dev != device:
                    raise SandboxUnavailable("Workspace contains a nested filesystem")
                if stat.S_ISDIR(info.st_mode):
                    directories.append(path)
                elif stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    if info.st_nlink != 1:
                        raise SandboxUnavailable("Workspace contains a hardlinked file")
                else:
                    raise SandboxUnavailable("Workspace contains a special file")


def _check_git_tree(root: Path, deadline: float, *, exclude_node_modules: bool = False) -> None:
    """Preflight visible worktree files without inspecting protected data or .git."""
    device = root.stat().st_dev
    directories = [root]
    entry_count = 0
    while directories:
        _require_preflight_time(deadline)
        with os.scandir(directories.pop()) as entries:
            for entry in entries:
                _require_preflight_time(deadline)
                entry_count += 1
                if entry_count > MAX_PREFLIGHT_ENTRIES:
                    raise SandboxUnavailable(
                        f"Workspace preflight exceeds the {MAX_PREFLIGHT_ENTRIES} entry limit"
                    )
                folded = entry.name.casefold()
                if (folded in {".git", ".venv", ".local", "config.local.json"}
                        or folded.startswith(".env") or (exclude_node_modules and _is_node_modules(entry.name))):
                    continue
                info = entry.stat(follow_symlinks=False)
                if info.st_dev != device:
                    raise SandboxUnavailable("Workspace contains a nested filesystem")
                if stat.S_ISDIR(info.st_mode):
                    directories.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    if info.st_nlink != 1:
                        raise SandboxUnavailable("Workspace contains a hardlinked file")
                else:
                    raise SandboxUnavailable("Workspace contains a special file")


def _profile(root: Path, protected: set[Path], exclude_node_modules: bool = False) -> str:
    # Limit runtime exceptions to known system libraries and the trusted Python
    # interpreter. Never grant /System (which includes the user data volume) or
    # an entire Homebrew prefix. The single worker file also supports editable
    # installs without granting read access to the rest of the source checkout.
    runtime_dirs = {
        Path(p) for p in (
            "/bin", "/usr/bin", "/usr/lib", "/System/Library/dyld",
            "/System/Library/Frameworks", "/System/Library/PrivateFrameworks",
            "/System/Volumes/Preboot/Cryptexes/OS/usr/lib",
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
        )
    }
    runtime_files = {
        Path(p) for p in (
            "/dev/null", "/dev/random", "/dev/urandom", "/private/var/select/sh",
            "/opt/homebrew/bin/node",
        )
    }
    runtime_files.add(WORKER_PATH)
    python_paths = sysconfig.get_paths()
    for key in ("stdlib", "platstdlib", "purelib", "platlib"):
        runtime_dirs.add(Path(python_paths[key]).resolve())
    for prefix in {Path(sys.base_prefix), Path(sys.prefix)}:
        runtime_files.add(prefix / "pyvenv.cfg")
        # Framework Pythons may need a real framework executable and libpython.
        runtime_files.update(prefix.glob("Python*"))
        runtime_files.update((prefix / "lib").glob("libpython*.dylib"))
        runtime_files.add(prefix / "Resources/Python.app/Contents/MacOS/Python")
    interpreter = Path(sys.executable)
    runtime_files.update({interpreter, interpreter.resolve()})
    # A venv launcher can have multiple symlink hops. dyld probes each.
    link = interpreter
    while link.is_symlink():
        target = Path(os.readlink(link))
        link = Path(os.path.normpath(link.parent / target))
        runtime_files.add(link)
    runtime_files.add(Path("/opt/homebrew/bin/node").resolve())
    for path in runtime_dirs | runtime_files:
        if path.is_relative_to(root) or root.is_relative_to(path):
            raise SandboxUnavailable("Trusted runtime must be outside the writable workspace")

    def expr(operation: str, path: Path) -> str:
        return f"({operation} {json.dumps(str(path), ensure_ascii=False)})"

    read_rules = [expr("subpath", p) for p in sorted(runtime_dirs)]
    read_rules += [expr("literal", p) for p in sorted(runtime_files)]
    # Metadata on the parents is needed for dyld to follow symlinks, including
    # the framework Python launcher and its runtime. Listing parents is denied.
    parents = set(root.parents)
    for path in runtime_dirs | runtime_files:
        parents.update(path.parents)
    meta_rules = [expr("literal", p) for p in sorted(parents)]
    protected_rules = [expr("subpath", p) for p in sorted(protected)]
    protected_parents = {root}
    for path in protected:
        protected_parents.update(p for p in path.parents if p.is_relative_to(root))
    parent_rules = [expr("literal", p) for p in sorted(protected_parents)]
    # Restrict permission-changing and link operations even on workspace files.
    # No Mach services, outgoing sockets, inherited TTY or host environment.
    parts = [
        "(version 1)", "(deny default)", "(allow process-exec process-fork)",
        "(allow signal (target same-sandbox))",
        '(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name-prefix "machdep.cpu.")'
        ' (sysctl-name "kern.osrelease") (sysctl-name "kern.osversion")'
        ' (sysctl-name "kern.osproductversion") (sysctl-name "kern.argmax")'
        ' (sysctl-name "kern.usrstack64") (sysctl-name "sysctl.proc_cputype"))',
        "(allow file-read* (literal \"/\") " + " ".join(read_rules) + ")",
        "(allow file-read-metadata " + " ".join(meta_rules) + ")",
        '(allow file-read-metadata (subpath "/opt/homebrew/Cellar") (subpath "/opt/homebrew/opt"))',
        '(allow file-read* (regex #"^/opt/homebrew/Cellar/[^/]+/[^/]+/lib/[^/]+[.]dylib$"))',
        "(allow file-read* file-write-create file-write-data file-write-unlink"
        " file-write-mode file-write-times " + expr("subpath", root) + ")",
        '(allow file-write-data (literal "/dev/null"))',
        "(deny file-link file-clone)",
        # posix_spawn can start a new process group/session inside the kernel.
        # fork + exec still work and descendants remain in our killable group.
        '(deny syscall-unix (syscall-number SYS_setsid) (syscall-number SYS_setpgid)'
        ' (syscall-number SYS_posix_spawn))',
        "(deny file-write-unlink file-write-mode " + " ".join(parent_rules) + ")",
        "(deny file-read* file-write* (require-all " + expr("subpath", root)
        + ' (require-any (regex #"/[.]([Gg][Ii][Tt]|[Vv][Ee][Nn][Vv])(/|$)")'
        + ' (regex #"/[.][Ee][Nn][Vv][^/]*(/|$)"))))',
    ]
    if protected_rules:
        parts.append("(deny file-read* file-write* " + " ".join(protected_rules) + ")")
    if exclude_node_modules:
        parts.append(_deny_node_modules(root))
    return "\n".join(parts)


def _capture(proc: subprocess.Popen, data: bytes, deadline: float, limit: int) -> dict:
    outputs = {"stdout": bytearray(), "stderr": bytearray()}
    remaining = limit
    truncated = False
    timed_out = False
    with selectors.DefaultSelector() as selector:
        for stream_name in outputs:
            stream = getattr(proc, stream_name)
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, stream_name)
        if data:
            os.set_blocking(proc.stdin.fileno(), False)
            selector.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        else:
            proc.stdin.close()
        offset = 0
        while selector.get_map() or proc.poll() is None:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            if not selector.get_map():
                try:
                    proc.wait(timeout=left)
                except subprocess.TimeoutExpired:
                    timed_out = True
                break
            for key, _ in selector.select(left):
                if key.data == "stdin":
                    try:
                        offset += os.write(key.fd, data[offset:offset + 4096])
                    except BrokenPipeError:
                        offset = len(data)
                    if offset == len(data):
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    continue
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                take = min(remaining, len(chunk))
                outputs[key.data].extend(chunk[:take])
                remaining -= take
                truncated |= take < len(chunk)
    return {
        "stdout": outputs["stdout"].decode("utf-8", "replace"),
        "stderr": outputs["stderr"].decode("utf-8", "replace"),
        "timed_out": timed_out, "truncated": truncated,
    }


def _reap(proc: subprocess.Popen, *, group: bool) -> None:
    try:
        if group:
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=REAP_GRACE_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise SandboxUnavailable("Sandbox process did not exit within the cleanup grace") from exc


def _trusted_git_binary(deadline: float) -> tuple[Path, Path, tuple[Path, ...]]:
    """Find Apple Git (or the fixed Homebrew install) without consulting PATH."""
    fixed = (
        Path("/Applications/Xcode.app/Contents/Developer/usr/bin/git"),
        Path("/Library/Developer/CommandLineTools/usr/bin/git"),
        Path("/opt/homebrew/bin/git"),
    )
    apple_binaries = set()
    for fixed_path in fixed[:2]:
        try:
            apple_binaries.add(fixed_path.resolve(strict=True))
        except OSError:
            pass
    candidates: list[Path] = []
    xcrun = Path("/usr/bin/xcrun")
    if xcrun.is_file():
        try:
            remaining = max(0.1, deadline - time.monotonic())
            result = subprocess.run(
                [str(xcrun), "--find", "git"], capture_output=True, check=False,
                timeout=min(3, remaining), env={"HOME": "/dev/null", "LANG": "C",
                                                "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            )
            if result.returncode == 0:
                reported = result.stdout.decode("utf-8", "strict").strip()
                if reported:
                    candidates.append(Path(reported))
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            pass
    candidates.extend(fixed)

    seen: set[Path] = set()
    for candidate in candidates:
        _require_preflight_time(deadline)
        try:
            binary = candidate.resolve(strict=True)
            if binary in seen or not binary.is_file() or not os.access(binary, os.X_OK):
                continue
            seen.add(binary)
            is_apple_git = binary in apple_binaries
            is_homebrew_git = (
                candidate == fixed[2]
                and binary.is_relative_to(Path("/opt/homebrew/Cellar/git"))
                and binary.name == "git"
            )
            if not (is_apple_git or is_homebrew_git):
                continue
            core = binary.parent.parent / "libexec" / "git-core"
            libraries: tuple[Path, ...] = ()
            if is_homebrew_git:
                libraries = _homebrew_git_libraries(binary, deadline)
            return binary, core, libraries
        except (OSError, RuntimeError, ValueError):
            continue
    raise SandboxUnavailable("A trusted system Git installation is unavailable")


def _homebrew_git_libraries(binary: Path, deadline: float) -> tuple[Path, ...]:
    """Resolve Homebrew Git's linked libraries to exact Cellar files."""
    otool = Path("/usr/bin/otool")
    if not otool.is_file():
        raise SandboxUnavailable("Git runtime dependencies are unavailable")
    env = {"HOME": "/dev/null", "LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    try:
        remaining = max(0.1, deadline - time.monotonic())
        links = subprocess.run([str(otool), "-L", str(binary)], capture_output=True,
                               check=True, timeout=min(3, remaining), env=env).stdout.decode()
        load_commands = subprocess.run([str(otool), "-l", str(binary)], capture_output=True,
                                       check=True, timeout=min(3, remaining), env=env).stdout.decode()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise SandboxUnavailable("Git runtime dependencies are unavailable") from None
    rpaths = []
    for line in load_commands.splitlines():
        stripped = line.strip()
        if stripped.startswith("path "):
            value = stripped[5:].split(" (offset ", 1)[0]
            if value.startswith("@loader_path/"):
                value = str(binary.parent / value[len("@loader_path/"):])
            elif value.startswith("@executable_path/"):
                value = str(binary.parent / value[len("@executable_path/"):])
            if value.startswith("/"):
                rpaths.append(Path(value))
    resolved = set()
    for line in links.splitlines()[1:]:
        value = line.strip().split(" (compatibility version ", 1)[0]
        candidates = []
        if value.startswith("/"):
            candidates.append(Path(value))
        elif value.startswith("@rpath/"):
            suffix = value[len("@rpath/"):]
            candidates.extend(path / suffix for path in rpaths)
        elif value.startswith("@loader_path/"):
            candidates.append(binary.parent / value[len("@loader_path/"):])
        elif value.startswith("@executable_path/"):
            candidates.append(binary.parent / value[len("@executable_path/"):])
        if not candidates:
            raise SandboxUnavailable("Git runtime dependencies are unavailable")
        found = None
        for path in candidates:
            try:
                real = path.resolve(strict=True)
            except OSError:
                continue
            if real.is_file() and (
                    real.is_relative_to(Path("/usr/lib"))
                    or real.is_relative_to(Path("/System/Library"))
                    or real.is_relative_to(Path("/opt/homebrew/Cellar"))):
                found = real
                break
        if found is None:
            raise SandboxUnavailable("Git runtime dependencies are unavailable")
        resolved.add(found)
    return tuple(sorted(resolved))


def _git_profile(root: Path, binary: Path, git_core: Path,
                 libraries: tuple[Path, ...], *, exclude_node_modules: bool = False) -> str:
    runtime_dirs = {
        Path(p) for p in (
            "/bin", "/usr/bin", "/usr/lib", "/System/Library/dyld",
            "/System/Library/Frameworks", "/System/Library/PrivateFrameworks",
            # Apple Git's precompose handling loads UTF-8-MAC tables here.
            "/usr/share/i18n",
            "/System/Volumes/Preboot/Cryptexes/OS/usr/lib",
            "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
        )
    }
    runtime_files = {Path("/dev/null"), binary, *libraries}
    read_dirs = {p for p in (git_core,) if p.is_dir()}
    if any(path.is_relative_to(root) or root.is_relative_to(path)
           for path in runtime_dirs | runtime_files | read_dirs):
        raise SandboxUnavailable("Trusted Git runtime must be outside the workspace")

    def expr(operation: str, path: Path) -> str:
        return f"({operation} {json.dumps(str(path), ensure_ascii=False)})"

    read_rules = [expr("subpath", p) for p in sorted(runtime_dirs | read_dirs)]
    read_rules += [expr("literal", p) for p in sorted(runtime_files)]
    # iconv walks this parent directory before opening the restricted tables.
    read_rules.append(expr("literal", Path("/usr/share")))
    parents = set(root.parents)
    for path in runtime_dirs | runtime_files | read_dirs:
        parents.update(path.parents)
    meta_rules = [expr("literal", p) for p in sorted(parents)]
    # These protections cover paths historically hidden by the file worker,
    # plus its .env* rule. .git remains readable only to this fixed Git tool.
    protected_regex = (
        r"(/[.]([Ee][Nn][Vv][^/]*|[Vv][Ee][Nn][Vv]|[Ll][Oo][Cc][Aa][Ll])(/|$)"
        r"|/[Cc][Oo][Nn][Ff][Ii][Gg][.][Ll][Oo][Cc][Aa][Ll][.][Jj][Ss][Oo][Nn](/|$))"
    )
    rules = [
        "(version 1)", "(deny default)", "(allow process-fork)",
        f"(allow process-exec {expr('literal', binary)})",
        "(allow signal (target same-sandbox))",
        '(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name-prefix "machdep.cpu.")'
        ' (sysctl-name "kern.osrelease") (sysctl-name "kern.osversion")'
        ' (sysctl-name "kern.osproductversion") (sysctl-name "kern.argmax")'
        ' (sysctl-name "kern.usrstack64") (sysctl-name "sysctl.proc_cputype"))',
        "(allow file-read* (literal \"/\") " + " ".join(read_rules) + ")",
        "(allow file-read-metadata " + " ".join(meta_rules) + ")",
        "(allow file-read* (subpath " + json.dumps(str(root), ensure_ascii=False) + "))",
        '(allow file-write-data (literal "/dev/null"))',
        "(deny file-write* (subpath " + json.dumps(str(root), ensure_ascii=False) + "))",
        "(deny file-read* file-write* (require-all (subpath "
        + json.dumps(str(root), ensure_ascii=False) + ") (regex #\""
        + protected_regex + "\")))",
        "(deny file-link file-clone)",
        '(deny syscall-unix (syscall-number SYS_setsid) (syscall-number SYS_setpgid)'
        ' (syscall-number SYS_posix_spawn))',
    ]
    if exclude_node_modules:
        rules.append(_deny_node_modules(root))
    return "\n".join(rules)


def run_git_command(root: Path, args: list[str], *, timeout_seconds: int = 15,
                    max_output_bytes: int = 65536, exclude_node_modules: bool = False) -> dict:
    """Run one fixed read-only Git operation under its own stricter Seatbelt profile.

    Unlike run_command, this entry point never creates scratch space and gives
    the workspace no write permission. Only a trusted Git binary can execute;
    helper processes, network access, and inherited Git configuration are denied.
    """
    start = time.monotonic()
    root = Path(root)
    try:
        require_macos_seatbelt()
    except RuntimeError as exc:
        raise SandboxUnavailable(str(exc)) from None
    if root != root.resolve(strict=True) or not root.is_dir():
        raise SandboxUnavailable("Workspace must be a canonical directory")
    if (not isinstance(args, list) or not args or args[0] not in {"status", "diff", "log"}
            or any(not isinstance(arg, str) or "\0" in arg for arg in args)
            or sum(len(arg) for arg in args) > 65536):
        raise ValueError("Invalid fixed Git operation")
    if not 0 < timeout_seconds <= 15 or not 0 <= max_output_bytes <= 65536:
        raise ValueError("Invalid Git operation limit")
    deadline = start + timeout_seconds
    descriptor = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SandboxUnavailable("Workspace has an active command") from exc
        metadata = root / ".git"
        try:
            info = metadata.lstat()
        except OSError:
            raise SandboxUnavailable("Workspace is not a supported Git repository") from None
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise SandboxUnavailable("Workspace must contain a real .git directory")
        if info.st_dev != root.stat().st_dev:
            raise SandboxUnavailable("Git metadata must be on the workspace filesystem")
        for forbidden in (metadata / "commondir", metadata / "objects" / "info" / "alternates"):
            if os.path.lexists(forbidden):
                raise SandboxUnavailable("External Git metadata references are not supported")
        _check_git_tree(root, deadline, exclude_node_modules=exclude_node_modules)
        binary, git_core, libraries = _trusted_git_binary(deadline)
        _require_preflight_time(deadline)
        profile = _git_profile(root, binary, git_core, libraries, exclude_node_modules=exclude_node_modules)
        env = {
            "HOME": "/dev/null", "PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_PAGER": "cat",
            "GIT_ATTR_NOSYSTEM": "1",
        }
        git_args = [
            str(binary), f"--git-dir={metadata}", f"--work-tree={root}", "--no-pager",
            "-c", "core.bare=false", "-c", "core.hooksPath=/dev/null",
            "-c", "core.fsmonitor=false", "-c", "core.pager=cat",
            "-c", "core.excludesFile=/dev/null", "-c", "core.attributesFile=/dev/null",
            "-c", "diff.external=", "-c", "protocol.allow=never", *args,
        ]
        _require_preflight_time(deadline)
        proc = subprocess.Popen(
            [str(SEATBELT_EXECUTABLE), "-p", profile, *git_args], cwd=root, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, close_fds=True,
        )
        try:
            result = _capture(proc, b"", deadline, max_output_bytes)
        finally:
            try:
                _reap(proc, group=True)
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    stream.close()
        result["exit_code"] = proc.returncode
        return result
    finally:
        os.close(descriptor)


def run_command(root: Path, argv: list[str], *, timeout_seconds: int = 15,
                max_output_bytes: int = 16384, input_text: str | None = None,
                protected_paths: tuple[Path, ...] = (), exclude_node_modules: bool = False) -> dict:
    """Execute argv on this Mac with a sanitized environment and bounded output.

    root is an already-authorized, canonical directory. protected_paths may be
    absolute or relative to root. Preflight and execution share one deadline.
    Afterward, group reaping and sandboxed scratch cleanup have at most seven
    seconds of additional wait. Deadlines are checked between local filesystem
    calls. A single kernel operation still depends on OS responsiveness.
    Isolation setup errors raise SandboxUnavailable before execution.
    """
    start = time.monotonic()
    root = Path(root)
    try:
        require_macos_seatbelt()
    except RuntimeError as exc:
        raise SandboxUnavailable(str(exc)) from None
    if root != root.resolve(strict=True) or not root.is_dir():
        raise SandboxUnavailable("Workspace must be a canonical directory")
    if not argv or not isinstance(argv[0], str) or not argv[0] or argv[0].startswith("-") or any(not isinstance(arg, str) or "\0" in arg for arg in argv):
        raise ValueError("Command requires an argv list of strings")
    if exclude_node_modules and argv != [sys.executable, "-I", str(WORKER_PATH)]:
        # The fixed worker opens every directory component without following
        # symlinks. Arbitrary commands may create through a symlink alias.
        raise SandboxUnavailable("The node_modules exclusion requires the fixed file worker")
    if not 0 < timeout_seconds <= 120 or not 0 <= max_output_bytes <= 2**21:
        raise ValueError("Invalid timeout or output limit")
    deadline = start + timeout_seconds
    protected = set()
    for value in protected_paths:
        _require_preflight_time(deadline)
        path = root / value
        if not path.is_relative_to(root) or path == root or ".." in path.parts:
            raise ValueError("Protected path must be below the workspace")
        protected.add(path)
        # An existing symlink can also name an otherwise accessible target.
        resolved = path.resolve(strict=False)
        if resolved.is_relative_to(root):
            protected.add(resolved)
    descriptor = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        # All gateways using the same directory serialize host-side inspection,
        # launch and cleanup. Untrusted descendants inherit no copy of this fd.
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SandboxUnavailable("Workspace has an active command") from exc
        _check_tree(root, protected, deadline, exclude_node_modules=exclude_node_modules)
        _require_preflight_time(deadline)
        profile = _profile(root, protected, exclude_node_modules)
        _require_preflight_time(deadline)
        scratch = tempfile.mkdtemp(dir=root, prefix=".gemini-run-")
        env = {
            "PATH": "/usr/bin:/bin:/opt/homebrew/bin", "LANG": "C", "HOME": scratch,
            "TMPDIR": scratch, "ZDOTDIR": scratch, "OPENSSL_CONF": "/dev/null",
        }
        run_profile = profile + "\n(deny file-write-unlink file-write-mode (literal " + json.dumps(
            scratch, ensure_ascii=False) + "))"
        try:
            data = (input_text or "").encode()
            _require_preflight_time(deadline)
            proc = subprocess.Popen(
                [str(SEATBELT_EXECUTABLE), "-p", run_profile, *argv], cwd=root, env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True, close_fds=True,
            )
            try:
                result = _capture(proc, data, deadline, max_output_bytes)
            finally:
                try:
                    _reap(proc, group=True)
                finally:
                    for stream in (proc.stdin, proc.stdout, proc.stderr):
                        stream.close()
            result["exit_code"] = proc.returncode
            return result
        finally:
            # Commands may move project data into their scratch folder. Cleanup
            # must observe the same protected-path policy as the command itself.
            try:
                os.rmdir(scratch)
            except OSError:
                cleanup = subprocess.Popen(
                    [str(SEATBELT_EXECUTABLE), "-p", profile, "/bin/rm", "-rf", scratch],
                    cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, close_fds=True,
                )
                try:
                    cleanup.wait(timeout=SCRATCH_CLEANUP_SECONDS)
                except subprocess.TimeoutExpired as exc:
                    _reap(cleanup, group=False)
                    raise SandboxUnavailable("Sandbox scratch cleanup exceeded its time limit") from exc
                if cleanup.returncode or os.path.lexists(scratch):
                    raise SandboxUnavailable("Sandbox scratch cleanup refused protected or busy files")
    finally:
        os.close(descriptor)
