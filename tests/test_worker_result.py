import json

import pytest

from gemini_local_mcp.server import decode_worker_result


def result(*, stdout="", stderr="", code=0, timed_out=False, truncated=False):
    return {"stdout": stdout, "stderr": stderr, "exit_code": code, "timed_out": timed_out, "truncated": truncated}


def test_sandbox_startup_failure_is_not_reported_as_json_error():
    with pytest.raises(ValueError, match=r"macOS refused worker sandbox initialization \(exit 71\)"):
        decode_worker_result(result(code=71, stderr="sandbox-exec: sandbox_apply: Operation not permitted\nSYNTHETIC PRIVATE DATA"))


@pytest.mark.parametrize("output", ["", "SYNTHETIC PRIVATE DATA", "[]", "null", '{"ok":true}'])
def test_worker_protocol_failure_does_not_echo_payload(output):
    with pytest.raises(ValueError) as error:
        decode_worker_result(result(stdout=output, code=1))
    assert "SYNTHETIC PRIVATE DATA" not in str(error.value)
    assert "Expecting value" not in str(error.value)


def test_success_and_explicit_worker_refusal():
    assert decode_worker_result(result(stdout=json.dumps({"ok": True, "result": {"entries": []}}))) == {"entries": []}
    with pytest.raises(ValueError, match="filesystem operation refused"):
        decode_worker_result(result(stdout=json.dumps({"ok": False, "error": "filesystem operation refused"}), code=1))


@pytest.mark.parametrize("field", ["timed_out", "truncated"])
def test_worker_limit_failures_are_not_json_failures(field):
    with pytest.raises(ValueError, match="resource limit"):
        decode_worker_result(result(**{field: True}))
