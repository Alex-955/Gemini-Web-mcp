import json
import io
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import threading
import time

import pytest


def _start_driver(tmp_path: Path, driver: str):
    process = subprocess.Popen([sys.executable, "-I", "-c", driver], cwd=tmp_path,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True, start_new_session=True)
    events: queue.Queue[dict] = queue.Queue()

    def collect_events():
        assert process.stderr is not None
        for line in process.stderr:
            events.put(json.loads(line))

    reader = threading.Thread(target=collect_events, daemon=True)
    reader.start()
    return process, events, reader


def _start_supervisor(tmp_path: Path, ssh_arguments: list[str], *, retry: float, grace: float,
                      maximum: float = 30.0, stable_after: float = 60.0):
    driver = "\n".join([
        "from gemini_local_mcp import tunnel",
        f"tunnel.SSH_EXECUTABLE = {sys.executable!r}",
        f"tunnel.INITIAL_RETRY_SECONDS = {retry!r}",
        f"tunnel.MAX_RETRY_SECONDS = {maximum!r}",
        f"tunnel.RESET_AFTER_SECONDS = {stable_after!r}",
        f"tunnel.TERMINATE_GRACE_SECONDS = {grace!r}",
        f"raise SystemExit(tunnel.supervise({ssh_arguments!r}))",
    ])
    return _start_driver(tmp_path, driver)


def _wait_event(events: queue.Queue[dict], name: str, timeout: float = 5.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    found = []
    while time.monotonic() < deadline:
        try:
            event = events.get(timeout=max(0.01, deadline - time.monotonic()))
        except queue.Empty as exc:
            raise AssertionError(f"timed out waiting for event {name}") from exc
        found.append(event)
        if event.get("event") == name:
            return found
    raise AssertionError(f"timed out waiting for event {name}")


def _remaining_events(events: queue.Queue[dict], reader: threading.Thread) -> list[dict]:
    reader.join(timeout=3)
    found = []
    while True:
        try:
            found.append(events.get_nowait())
        except queue.Empty:
            return found


def _wait_for_file(path: Path, process: subprocess.Popen, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            raise AssertionError("tunnel supervisor exited before the synthetic SSH process started")
        time.sleep(0.01)
    raise AssertionError("timed out waiting for a synthetic SSH process marker")


def _wait_until_not_running(pid: int, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)],
                                capture_output=True, text=True, check=False)
        state = result.stdout.strip()
        if not state or state.startswith("Z"):
            return
        time.sleep(0.02)
    pytest.fail("synthetic SSH helper remained running after tunnel shutdown")


def _stop_supervisor(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


@pytest.mark.parametrize("first_returncode", [0, 23])
def test_restarts_after_any_exit_cleans_child_group_and_redacts_ssh_arguments(tmp_path, first_returncode):
    counter = tmp_path / "attempts"
    child_pid = tmp_path / "helper.pid"
    child_stopped = tmp_path / "helper.stopped"
    child_source = "\n".join([
        "from pathlib import Path",
        "import os, signal, sys, time",
        "pid_path, stopped_path = map(Path, sys.argv[1:3])",
        "def stop(_signum, _frame):",
        "    stopped_path.write_text('stopped')",
        "    raise SystemExit(0)",
        "signal.signal(signal.SIGTERM, stop)",
        "pid_path.write_text(str(os.getpid()))",
        "while True:",
        "    time.sleep(0.05)",
    ])
    fake_ssh = f"""
from pathlib import Path
import subprocess
import sys
import time

counter = Path(sys.argv[1])
attempt = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(attempt))
if attempt == 1:
    raise SystemExit(int(sys.argv[2]))

child_source = {child_source!r}
subprocess.Popen([sys.executable, "-I", "-c", child_source, sys.argv[3], sys.argv[4]])
while True:
    time.sleep(0.05)
"""
    secret_argument = "SYNTHETIC_PRIVATE_KEY_PATH_DO_NOT_LOG"
    ssh_arguments = ["-I", "-c", fake_ssh, str(counter), str(first_returncode),
                     str(child_pid), str(child_stopped), secret_argument]
    process, events, reader = _start_supervisor(tmp_path, ssh_arguments, retry=0.05, grace=0.3)
    try:
        _wait_for_file(child_pid, process)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=3) == 0
        _wait_for_file(child_stopped, process, timeout=1)
        _wait_until_not_running(int(child_pid.read_text()))
    finally:
        _stop_supervisor(process)

    records = _remaining_events(events, reader)
    assert counter.read_text() == "2"
    assert {record.get("returncode") for record in records if record.get("event") == "ssh_exit"} >= {first_returncode}
    assert sum(record.get("event") == "retry" for record in records) == 1
    assert any(record.get("event") == "supervisor_stopped" for record in records)
    rendered = json.dumps(records)
    assert secret_argument not in rendered
    assert fake_ssh not in rendered


def test_stop_signal_cancels_backoff_without_restarting(tmp_path):
    counter = tmp_path / "attempts"
    fake_ssh = f"""
from pathlib import Path
import sys
counter = Path(sys.argv[1])
attempt = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(attempt))
raise SystemExit(17)
"""
    secret_argument = "SYNTHETIC_TOKEN_DO_NOT_LOG"
    process, events, reader = _start_supervisor(
        tmp_path, ["-I", "-c", fake_ssh, str(counter), secret_argument], retry=30.0, grace=0.1)
    try:
        emitted = _wait_event(events, "retry")
        assert any(item.get("returncode") == 17 for item in emitted)
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=1) == 0
        assert time.monotonic() - started < 1
    finally:
        _stop_supervisor(process)

    records = emitted + _remaining_events(events, reader)
    assert counter.read_text() == "1"
    assert sum(record.get("event") == "retry" for record in records) == 1
    assert any(record.get("event") == "supervisor_stopped" for record in records)
    assert secret_argument not in json.dumps(records)
    assert fake_ssh not in json.dumps(records)


def test_retry_backoff_grows_to_configured_cap(tmp_path):
    counter = tmp_path / "attempts"
    fake_ssh = f"""
from pathlib import Path
import sys
counter = Path(sys.argv[1])
attempt = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(attempt))
raise SystemExit(0)
"""
    process, events, reader = _start_supervisor(
        tmp_path, ["-I", "-c", fake_ssh, str(counter)], retry=0.01, maximum=0.04, grace=0.1)
    observed = []
    retries = []
    try:
        deadline = time.monotonic() + 5
        while len(retries) < 3 and time.monotonic() < deadline:
            try:
                event = events.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty as exc:
                raise AssertionError("timed out waiting for capped retries") from exc
            observed.append(event)
            if event.get("event") == "retry":
                retries.append(event["delay_seconds"])
        assert retries == pytest.approx([0.01, 0.02, 0.04])
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=1) == 0
    finally:
        _stop_supervisor(process)

    records = observed + _remaining_events(events, reader)
    assert counter.read_text() == "3"
    assert sum(record.get("event") == "retry" for record in records) == 3


def test_stable_ssh_runtime_resets_backoff(tmp_path):
    counter = tmp_path / "attempts"
    fake_ssh = f"""
from pathlib import Path
import sys
import time
counter = Path(sys.argv[1])
attempt = int(counter.read_text()) + 1 if counter.exists() else 1
counter.write_text(str(attempt))
time.sleep(0.03)
raise SystemExit(0)
"""
    process, events, reader = _start_supervisor(
        tmp_path, ["-I", "-c", fake_ssh, str(counter)], retry=0.02,
        maximum=0.08, stable_after=0.01, grace=0.1)
    observed = []
    retries = []
    try:
        deadline = time.monotonic() + 5
        while len(retries) < 2 and time.monotonic() < deadline:
            try:
                event = events.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty as exc:
                raise AssertionError("timed out waiting for stable reconnects") from exc
            observed.append(event)
            if event.get("event") == "retry":
                retries.append(event["delay_seconds"])
        assert retries == pytest.approx([0.02, 0.02])
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=1) == 0
    finally:
        _stop_supervisor(process)

    records = observed + _remaining_events(events, reader)
    assert counter.read_text() == "2"
    assert sum(record.get("event") == "retry" for record in records) == 2


def test_closed_event_stream_does_not_orphan_ssh_and_restores_signals(tmp_path):
    child_pid = tmp_path / "ssh.pid"
    child_stopped = tmp_path / "ssh.stopped"
    result_path = tmp_path / "result"
    fake_ssh = f"""
from pathlib import Path
import os, signal, sys, time
pid_path, stopped_path = map(Path, sys.argv[1:3])
def stop(_signum, _frame):
    stopped_path.write_text('stopped')
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
pid_path.write_text(str(os.getpid()))
while True:
    time.sleep(0.05)
"""
    ssh_arguments = ["-I", "-c", fake_ssh, str(child_pid), str(child_stopped)]
    driver = "\n".join([
        "import io, signal, sys",
        "from pathlib import Path",
        "from gemini_local_mcp import tunnel",
        f"tunnel.SSH_EXECUTABLE = {sys.executable!r}",
        "original_stderr = sys.stderr",
        "closed_stream = io.StringIO()",
        "closed_stream.close()",
        "sys.stderr = closed_stream",
        "original_handler = signal.getsignal(signal.SIGTERM)",
        f"result = tunnel.supervise({ssh_arguments!r})",
        "restored = signal.getsignal(signal.SIGTERM) is original_handler",
        "sys.stderr = original_stderr",
        f"Path({str(result_path)!r}).write_text(str(result) + ':' + str(restored))",
    ])
    process, events, reader = _start_driver(tmp_path, driver)
    try:
        _wait_for_file(child_pid, process)
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=3) == 0
        _wait_for_file(child_stopped, process, timeout=1)
        _wait_until_not_running(int(child_pid.read_text()))
    finally:
        _stop_supervisor(process)

    assert result_path.read_text() == "0:True"
    assert _remaining_events(events, reader) == []


def test_wait_failure_cleans_ssh_group_and_restores_signal_handlers(tmp_path):
    child_pid = tmp_path / "ssh.pid"
    result_path = tmp_path / "result"
    fake_ssh = f"""
from pathlib import Path
import os, time
Path({str(child_pid)!r}).write_text(str(os.getpid()))
while True:
    time.sleep(0.05)
"""
    ssh_arguments = ["-I", "-c", fake_ssh]
    driver = "\n".join([
        "import signal, time",
        "from pathlib import Path",
        "from gemini_local_mcp import tunnel",
        f"tunnel.SSH_EXECUTABLE = {sys.executable!r}",
        f"tunnel.TERMINATE_GRACE_SECONDS = 0.2",
        "original_handler = signal.getsignal(signal.SIGTERM)",
        "def broken_wait(_child, _stop):",
        f"    marker = Path({str(child_pid)!r})",
        "    deadline = time.monotonic() + 2",
        "    while not marker.exists() and time.monotonic() < deadline:",
        "        time.sleep(0.01)",
        "    raise RuntimeError('synthetic wait failure')",
        "tunnel._wait_for_ssh = broken_wait",
        "try:",
        f"    tunnel.supervise({ssh_arguments!r})",
        "except RuntimeError:",
        "    result = 'RuntimeError'",
        "else:",
        "    result = 'no error'",
        "restored = signal.getsignal(signal.SIGTERM) is original_handler",
        f"Path({str(result_path)!r}).write_text(str(result) + ':' + str(restored))",
    ])
    process, events, reader = _start_driver(tmp_path, driver)
    _wait_for_file(child_pid, process)
    assert process.wait(timeout=3) == 0

    _wait_until_not_running(int(child_pid.read_text()))
    assert result_path.read_text() == "RuntimeError:True"
    records = _remaining_events(events, reader)
    assert any(record.get("event") == "ssh_started" for record in records)
    assert not any(record.get("event") == "retry" for record in records)
