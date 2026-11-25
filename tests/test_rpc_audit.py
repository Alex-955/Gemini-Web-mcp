import asyncio
import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from gemini_local_mcp import rpc_audit, server


JSON = [(b"content-type", b"application/json; charset=utf-8")]
SECRET = "private-synthetic-marker"
SCOPE = {"type": "http", "method": "POST", "path": "/mcp", "query_string": SECRET.encode(),
         "headers": [*JSON, (b"authorization", SECRET.encode())]}


def parts(kind, chunks):
    return [{"type": kind, "body": chunk, "more_body": index < len(chunks) - 1}
            for index, chunk in enumerate(chunks)]


async def call(request=None, response=None, *, status=200, headers=JSON, scope=SCOPE, sink=None):
    incoming = parts("http.request", request or [b'{"method":"initialize"}'])
    outgoing = [{"type": "http.response.start", "status": status, "headers": headers},
                *parts("http.response.body", response or [b""])]
    received, sent, records = [], [], []
    pending = iter(incoming)

    async def receive():
        return next(pending)

    async def send(message):
        sent.append(message)

    async def app(current_scope, wrapped_receive, wrapped_send):
        assert current_scope is scope
        for _ in incoming:
            received.append(await wrapped_receive())
        for message in outgoing:
            await wrapped_send(message)

    await rpc_audit.RPCAuditMiddleware(app, sink or records.append)(scope, receive, send)
    assert [id(m) for m in incoming] == [id(m) for m in received]
    assert [id(m) for m in outgoing] == [id(m) for m in sent]
    assert SECRET not in json.dumps(records)
    for record in records:
        assert record.pop("timestamp_utc").endswith("+00:00")
        assert record.pop("event") == "mcp_rpc"
    return records


@pytest.mark.parametrize("method,result,fields", [
    ("initialize", {"protocolVersion": "2025-06-18", "serverInfo": SECRET}, {"protocol_version": "2025-06-18"}),
    ("initialize", {"protocolVersion": SECRET}, {}),
    ("initialize", {"protocolVersion": [SECRET]}, {}),
    ("tools/list", {"tools": [{"name": SECRET}] * 6}, {"tool_count": 6}),
    ("resources/list", {"resources": [SECRET]}, {}),
    ("prompts/list", {"prompts": [SECRET]}, {}),
])
async def test_completed_rpc_only_emits_whitelisted_structure(method, result, fields):
    payload = json.dumps({"jsonrpc": "2.0", "params": {"method": "tools/call", "input": [SECRET, '"}]']},
                          "id": SECRET, "method": method}).encode()
    reply = json.dumps({"jsonrpc": "2.0", "id": SECRET, "result": result}).encode()
    assert await call([payload[:10], payload[10:]], [reply[:9], reply[9:]]) == [
        {"method": method, "http_status": 200, "has_result": True, "has_error": False, **fields}]


@pytest.mark.parametrize("code,fields", [(-32602, {"error_code": -32602}), (True, {}), (2**200, {}), (SECRET, {})])
async def test_rpc_error_even_with_http_success(code, fields):
    error = {"code": code, "message": SECRET, "data": SECRET}
    reply = json.dumps({"jsonrpc": "2.0", "id": SECRET, "error": error}).encode()
    assert await call(response=[reply]) == [
        {"method": "initialize", "http_status": 200, "has_result": False, "has_error": True, **fields}]


async def test_call_arguments_and_response_never_decoded(monkeypatch):
    loads = json.loads
    decoded = []

    def observed_loads(value):
        decoded.append(bytes(value))
        return loads(value)

    monkeypatch.setattr(rpc_audit.json, "loads", observed_loads)
    request = json.dumps({"params": {"method": "initialize", "input": [SECRET]},
                          "method": "tools/call", "id": SECRET}).encode()
    response = json.dumps({"jsonrpc": "2.0", "result": {"content": [SECRET]}}).encode()
    assert await call([request], [response]) == [{"method": "tools/call", "http_status": 200}]
    assert decoded == [b'"params"', b'"method"', b'"tools/call"', b'"id"']


@pytest.mark.parametrize("payload", [
    b'{"method":"private-synthetic-marker"}', b'{"method":[]}', b'[{"method":"initialize"}]',
    b'{"params":{"method":"initialize"}}', b'{"method":"initialize","m\\u0065thod":"tools/call"}',
    b'{"method":"initialize"', b'{"method":"initialize"}{}', b'invalid json',
    b'{"method":"tools/list","params":"' + b"x" * rpc_audit._MAX_BODY + b'"}',
])
async def test_unknown_or_oversized_requests_skip_response(payload):
    reply = b'{"jsonrpc":"2.0","result":{"tools":[]}}'
    assert await call([payload[:20], payload[20:]], [reply]) == [{"method": "other", "http_status": 200}]


async def test_streaming_sse_empty_malformed_deep_and_oversized_responses():
    method_status = [{"method": "initialize", "http_status": 200}]
    assert await call(response=[b"data: " + SECRET.encode(), b"\n\n"], headers=[(b"content-type", b"text/event-stream")]) == method_status
    assert await call(response=[b"{", b"bad"]) == method_status
    assert await call(response=[b"[" * 1200, b"]" * 1200]) == method_status
    assert await call(response=[b" " * rpc_audit._MAX_BODY, b"{}"]) == method_status
    assert await call([b'{"method":"notifications/initialized"}'], status=202) == [
        {"method": "notifications/initialized", "http_status": 202}]


@pytest.mark.parametrize("changes", [{"type": "lifespan"}, {"path": "/token"}, {"method": "GET"}, {"headers": []}])
async def test_unmatched_scopes_bypass(changes):
    assert await call(scope={**SCOPE, **changes}) == []


async def test_sink_and_parse_failures_leave_delivery_intact(monkeypatch):
    def fail(*args):
        raise OSError(SECRET)

    assert await call(sink=fail) == []
    monkeypatch.setattr(rpc_audit, "_method", fail)
    assert await call() == [{"method": "other", "http_status": 200}]


@pytest.mark.parametrize("failure", [asyncio.CancelledError(), RuntimeError(SECRET)])
async def test_partial_response_preserves_original_failure(failure):
    records, delivered = [], []

    async def unrequested():
        pytest.fail("middleware read the incoming request before the app")

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": JSON})
        await send({"type": "http.response.body", "body": b"partial", "more_body": True})
        raise failure

    async def send(message):
        delivered.append(message)

    with pytest.raises(type(failure)) as raised:
        await rpc_audit.RPCAuditMiddleware(app, records.append)(SCOPE, unrequested, send)
    assert raised.value is failure
    assert not records and len(delivered) == 2


@pytest.mark.parametrize("enabled", [True, False])
def test_main_enables_middleware_only_with_audit_file(enabled, tmp_path, monkeypatch):
    app = object()
    launched, writes = [], []
    audit = tmp_path / "audit"
    args = ["server", "--config", "fake", "--auth-file", "fake", "--state-directory", str(tmp_path)]
    if enabled:
        args += ["--auth-audit-file", str(audit)]
    settings = SimpleNamespace(public_url="https://synthetic.invalid", host="127.0.0.1", port=1)
    monkeypatch.setattr(server.sys, "argv", args)
    monkeypatch.setattr(server.os, "umask", lambda _: None)
    monkeypatch.setattr(server, "load_settings", lambda _: settings)
    monkeypatch.setattr(server, "require_external_control_plane", lambda *a: None)
    monkeypatch.setattr(server, "google_provider", lambda *a, **kw: (object(), "synthetic"))
    monkeypatch.setattr(server, "create_mcp", lambda *a: SimpleNamespace(http_app=lambda **kw: app))
    monkeypatch.setattr(server, "exclusive_state", lambda _: nullcontext())
    monkeypatch.setattr(server.uvicorn, "run", lambda application, **kw: launched.append(application))
    monkeypatch.setattr(server, "_append_auth_audit", lambda path, record: writes.append((path, record)))
    server.main()
    if enabled:
        assert launched[0].app is app
        launched[0].sink({"event": "mcp_rpc"})
        assert writes == [(audit, {"event": "mcp_rpc"})]
    else:
        assert launched == [app]


@pytest.mark.parametrize("direction", ["receive", "send"])
async def test_broken_connection_propagates_exact_exception(direction):
    original = OSError(SECRET)
    records = []

    async def receive():
        if direction == "receive":
            raise original
        return {"type": "http.request", "body": b'{"method":"initialize"}'}

    async def send(message):
        if message["type"] == "http.response.body":
            raise original

    async def app(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": JSON})
        await send({"type": "http.response.body", "body": b"{}"})

    with pytest.raises(OSError) as raised:
        await rpc_audit.RPCAuditMiddleware(app, records.append)(SCOPE, receive, send)
    assert raised.value is original
    assert records == []


async def test_unread_body_is_never_consumed_even_for_http_error():
    records = []

    async def receive():
        pytest.fail("middleware read a body the app did not request")

    async def send(message):
        pass

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 401, "headers": JSON})
        await send({"type": "http.response.body", "body": b'{"error":"invalid_token"}'})

    await rpc_audit.RPCAuditMiddleware(app, records.append)(SCOPE, receive, send)
    assert len(records) == 1 and records[0]["method"] == "other" and records[0]["http_status"] == 401


async def test_real_fastmcp_handshake_and_discovery_emit_three_records():
    from fastmcp import FastMCP
    import httpx

    mcp = FastMCP("synthetic")

    @mcp.tool
    def ping() -> str:
        return "pong"

    app = mcp.http_app(path="/mcp", stateless_http=True, json_response=True)
    records = []
    transport = httpx.ASGITransport(app=rpc_audit.RPCAuditMiddleware(app, records.append))
    version = "2025-11-25"
    headers = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": version}
    async with app.lifespan(app), httpx.AsyncClient(transport=transport, base_url="http://localhost",
                                                    headers=headers) as client:
        init = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                              "params": {"protocolVersion": version, "capabilities": {},
                                                         "clientInfo": {"name": "synthetic", "version": "1"}}})
        ready = await client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

    assert [init.status_code, ready.status_code, tools.status_code] == [200, 202, 200]
    assert init.json()["result"]["protocolVersion"] == version
    assert [tool["name"] for tool in tools.json()["result"]["tools"]] == ["ping"]
    for record in records:
        assert record.pop("event") == "mcp_rpc"
        assert record.pop("timestamp_utc").endswith("+00:00")
        assert type(record["http_status"]) is int
    assert records == [
        {"method": "initialize", "http_status": 200, "has_result": True, "has_error": False,
         "protocol_version": version},
        {"method": "notifications/initialized", "http_status": 202},
        {"method": "tools/list", "http_status": 200, "has_result": True, "has_error": False, "tool_count": 1},
    ]


@pytest.mark.parametrize("status", [True, 99, 600, "200", 200.0])
async def test_invalid_http_status_is_ignored(status):
    assert await call(status=status) == []
