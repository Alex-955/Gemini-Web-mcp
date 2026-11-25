"""Supervise the private SSH reverse tunnel with bounded reconnect backoff."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Sequence


SSH_EXECUTABLE = "/usr/bin/ssh"
INITIAL_RETRY_SECONDS = 3.0
MAX_RETRY_SECONDS = 30.0
RESET_AFTER_SECONDS = 60.0
STOP_POLL_SECONDS = 0.2
TERMINATE_GRACE_SECONDS = 2.0


def _event(name: str, **fields: object) -> None:
    """Write one bounded event record; never include SSH arguments or stderr."""
    try:
        print(json.dumps({"event": name, **fields}, sort_keys=True, separators=(",", ":")),
              file=sys.stderr, flush=True)
    except (OSError, ValueError):
        # A closed log pipe must never terminate the SSH supervisor.
        pass


def _group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(pgid: int, signum: int) -> None:
    try:
        os.killpg(pgid, signum)
    except ProcessLookupError:
        pass


def _stop_process_group(child: subprocess.Popen[bytes]) -> None:
    """Stop SSH and any helpers in its private session, escalating if needed."""
    pgid = child.pid  # start_new_session makes the child's PID its process-group ID.
    if not _group_exists(pgid):
        if child.returncode is None:
            child.wait()
        return
    deadline = time.monotonic() + TERMINATE_GRACE_SECONDS
    _signal_group(pgid, signal.SIGTERM)
    try:
        child.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        pass

    while _group_exists(pgid) and time.monotonic() < deadline:
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    if _group_exists(pgid):
        _signal_group(pgid, signal.SIGKILL)
    if child.returncode is None:
        try:
            child.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            _signal_group(pgid, signal.SIGKILL)
            child.wait()


def _wait_for_ssh(child: subprocess.Popen[bytes], stop: threading.Event) -> int | None:
    while True:
        try:
            result = child.wait(timeout=STOP_POLL_SECONDS)
            return result
        except subprocess.TimeoutExpired:
            if stop.is_set():
                return None


def supervise(ssh_arguments: Sequence[str]) -> int:
    """Run only /usr/bin/ssh, restarting it until SIGINT or SIGTERM arrives."""
    if not ssh_arguments:
        raise ValueError("SSH arguments are required")
    stop = threading.Event()
    previous_handlers: dict[int, object] = {}

    def request_stop(_signum: int, _frame: object) -> None:
        stop.set()

    retry_seconds = INITIAL_RETRY_SECONDS
    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[signum] = signal.signal(signum, request_stop)
        _event("supervisor_started")
        while not stop.is_set():
            started_at = time.monotonic()
            try:
                child = subprocess.Popen(
                    [SSH_EXECUTABLE, *ssh_arguments],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    start_new_session=True,
                )
            except OSError:
                if stop.is_set():
                    break
                _event("ssh_start_failed")
                run_seconds = 0.0
            else:
                observed_returncode = None
                try:
                    _event("ssh_started")
                    observed_returncode = _wait_for_ssh(child, stop)
                finally:
                    # Every successful spawn owns one cleanup path, including
                    # logger and wait failures. Do not clean it again elsewhere.
                    _stop_process_group(child)
                run_seconds = time.monotonic() - started_at
                returncode = child.returncode if observed_returncode is None else observed_returncode
                _event("ssh_exit", returncode=returncode)

            if stop.is_set():
                break
            if run_seconds >= RESET_AFTER_SECONDS:
                retry_seconds = INITIAL_RETRY_SECONDS
            _event("retry", delay_seconds=retry_seconds)
            if stop.wait(retry_seconds):
                break
            retry_seconds = min(retry_seconds * 2, MAX_RETRY_SECONDS)
        _event("supervisor_stopped")
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments or arguments[0] != "--" or len(arguments) == 1:
        print("usage: python -m gemini_local_mcp.tunnel -- SSH_ARGUMENT ...", file=sys.stderr)
        return 2
    return supervise(arguments[1:])


if __name__ == "__main__":
    raise SystemExit(main())
