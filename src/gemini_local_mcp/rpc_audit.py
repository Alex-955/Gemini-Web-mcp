"""Observe completed MCP HTTP exchanges without retaining raw protocol data."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re

_MAX_BODY = 64 * 1024
_METHODS = frozenset({"initialize", "notifications/initialized", "tools/list", "resources/list",
                      "prompts/list", "tools/call"})
_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"})

# Traverse nesting and quoted strings opaquely. Only root keys and the value of
# the root method member are decoded. Tool arguments never become Python values.
_TOKEN = re.compile(rb'"(?:[^"\\]++|\\.)*+"|[{}\[\],]|[^"{}\[\],]++')
_METHOD_VALUE = re.compile(rb'\s*:\s*("(?:[^"\\]++|\\.)*+")\s*(?=[,}])')


def _method(body: bytearray) -> str:
    if not body or not body.lstrip().startswith(b"{"):
        return "other"
    closing = []
    root_key = False
    method = None
    index = 0
    while index < len(body):
        token = _TOKEN.match(body, index)
        if token is None:
            return "other"
        first = body[index]
        index = token.end()
        if first in (ord("{"), ord("[")):
            closing.append(ord("}") if first == ord("{") else ord("]"))
            root_key = len(closing) == 1
        elif first in (ord("}"), ord("]")):
            if not closing or closing.pop() != first:
                return "other"
            if not closing:
                return method if method is not None and not body[index:].strip() else "other"
        elif len(closing) == 1:
            if first == ord(","):
                root_key = True
            elif first == ord('"') and root_key:
                root_key = False
                if index - token.start() <= 38 and json.loads(token.group()) == "method":
                    value = _METHOD_VALUE.match(body, index)
                    if method is not None or value is None or value.end(1) - value.start(1) > 160:
                        return "other"
                    candidate = json.loads(value[1])
                    method = candidate if candidate in _METHODS else "other"
    return "other"


def _is_json(headers) -> bool:
    return any(name.lower() == b"content-type" and value.partition(b";")[0].strip().lower() == b"application/json"
               for name, value in headers)


def _capture(buffer, message):
    chunk = message.get("body", b"")
    if buffer is not None and len(chunk) <= _MAX_BODY - len(buffer):
        buffer.extend(chunk)
        return buffer
    return None


def _response_fields(body: bytearray, method: str) -> dict:
    envelope = json.loads(body)
    if not isinstance(envelope, dict) or envelope.get("jsonrpc") != "2.0":
        return {}
    fields = {"has_result": "result" in envelope, "has_error": "error" in envelope}
    error = envelope.get("error")
    if (isinstance(error, dict) and type(error.get("code")) is int
            and -(2**31) <= error["code"] < 2**31):
        fields["error_code"] = error["code"]
    result = envelope.get("result")
    if isinstance(result, dict):
        version = result.get("protocolVersion")
        if method == "initialize" and isinstance(version, str) and version in _VERSIONS:
            fields["protocol_version"] = version
        if method == "tools/list" and isinstance(result.get("tools"), list):
            fields["tool_count"] = len(result["tools"])
    return fields


class RPCAuditMiddleware:
    def __init__(self, app, sink):
        self.app = app
        self.sink = sink

    async def __call__(self, scope, receive, send):
        if (scope["type"] != "http" or scope.get("method") != "POST"
                or scope.get("path") != "/mcp" or not _is_json(scope.get("headers", []))):
            return await self.app(scope, receive, send)

        request_body = bytearray()
        response_body = None
        method = "other"
        status = None
        complete = False

        async def observe_receive():
            nonlocal request_body, method
            message = await receive()
            if message["type"] == "http.request" and request_body is not None:
                try:
                    request_body = _capture(request_body, message)
                    if request_body is not None and not message.get("more_body", False):
                        method = _method(request_body)
                        request_body = None
                except Exception:
                    request_body = None
            return message

        async def observe_send(message):
            nonlocal status, response_body, complete
            await send(message)
            try:
                if message["type"] == "http.response.start":
                    status = message["status"]
                    if method not in {"other", "tools/call"} and _is_json(message.get("headers", [])):
                        response_body = bytearray()
                elif message["type"] == "http.response.body":
                    if response_body is not None:
                        response_body = _capture(response_body, message)
                    complete = not message.get("more_body", False)
            except Exception:
                response_body = None

        await self.app(scope, observe_receive, observe_send)
        if complete and isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 599:
            record = {"event": "mcp_rpc", "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                      "method": method, "http_status": int(status)}
            if response_body:
                try:
                    record.update(_response_fields(response_body, method))
                except Exception:
                    pass
            try:
                self.sink(record)
            except Exception:
                pass
