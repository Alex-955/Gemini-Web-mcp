"""Run pinned native OAuth and httpcore2, replacing only the network backend."""

import asyncio
from base64 import b64encode
import json
import ssl
from urllib.parse import parse_qs
from urllib.request import getproxies_environment

import anyio
from authlib.integrations.base_client import OAuthError
import httpcore2
import httpx2
from httpx2 import _utils
from pydantic import SecretStr
import pytest

from gemini_local_mcp.oauth_connect import GOOGLE_TOKEN_URL, GoogleTokenHTTP, _ConnectTrace
from gemini_local_mcp.remote_auth import StableGoogleProvider


HOST = "oauth2.googleapis.com"
PROXY = "http://proxy.invalid:7890"


def native_client(auth="client_secret_basic"):
    # The method under test only reads these three synthetic factory inputs.
    provider = object.__new__(StableGoogleProvider)
    provider._upstream_client_id = "synthetic-client"
    provider._upstream_client_secret = SecretStr("synthetic-password")
    provider._token_endpoint_auth_method = auth
    return provider._create_upstream_oauth_client()


class Stream(httpcore2.AsyncMockStream):
    def __init__(self, wire, stage):
        super().__init__([])
        self.wire = wire
        self.stage = stage
        self.last_method = None
        self.closed = False

    async def start_tls(self, ssl_context, server_hostname, timeout=None):
        self.wire.tls.append((ssl_context, server_hostname, timeout))
        if self.stage == "cert":
            await self.aclose()  # the real AnyIO backend closes on TLS exceptions
            raise httpcore2.ConnectError("certificate") from ssl.SSLCertVerificationError()
        if self.stage == "tls":
            await self.aclose()
            raise httpcore2.ConnectError("synthetic")
        if self.stage == "slow_tls":
            await self.aclose()
            raise httpcore2.ConnectTimeout("synthetic")
        if self.stage == "hang_tls":
            self.wire.entered.set()
            await anyio.sleep_forever()
        return self

    async def write(self, buffer, timeout=None):
        if buffer.startswith(b"CONNECT "):
            self.last_method = "CONNECT"
            self.wire.connects.append(buffer)
        elif buffer.startswith(b"POST "):
            self.last_method = "POST"
            self.wire.headers.append(buffer)
            if self.stage == "post_headers":
                raise httpcore2.ConnectError("synthetic after header start")
        elif buffer and self.last_method == "POST":
            self.wire.bodies.append(buffer)
            if self.stage == "write":
                raise httpcore2.WriteError("synthetic")
            if self.stage == "write_timeout":
                raise httpcore2.WriteTimeout("synthetic")

    async def read(self, max_bytes, timeout=None):
        if self.last_method == "CONNECT":
            if self.stage == "connect_read":
                raise httpcore2.ReadError("synthetic proxy read")
            return b"HTTP/1.1 200 OK\r\n\r\n"
        if self.stage in {"read", "write"}:
            # httpcore attempts a response read after a failed write.
            raise httpcore2.ReadError("synthetic")
        if self.stage == "hang_read":
            self.wire.entered.set()
            await anyio.sleep_forever()
        return self.wire.response

    async def aclose(self):
        self.closed = True
        await super().aclose()


class Wire(httpcore2.AsyncNetworkBackend):
    def __init__(self, stages, status=200, body=None):
        self.stages = iter(stages)
        self.sockets = []
        self.tls, self.connects, self.headers, self.bodies = [], [], [], []
        self.streams = []
        self.entered = asyncio.Event()
        message = json.dumps(body or {"access_token": "synthetic-token", "expires_in": 30}).encode()
        self.response = (f"HTTP/1.1 {status} test\r\nContent-Length: {len(message)}\r\n\r\n".encode() + message)

    async def connect_tcp(self, host, port, timeout=None, **kwargs):
        self.sockets.append((host, port, timeout))
        stage = next(self.stages)
        if stage == "tcp":
            raise httpcore2.ConnectError("synthetic")
        stream = Stream(self, stage)
        self.streams.append(stream)
        return stream


def attach(native, wire):
    http = native._client.client
    transport = http._transport_for_url(httpx2.URL(GOOGLE_TOKEN_URL))
    transport._pool._network_backend = wire
    return http


@pytest.fixture(autouse=True)
def synthetic_proxy(monkeypatch):
    monkeypatch.setattr(_utils, "getproxies", lambda: {"https": PROXY})


@pytest.mark.parametrize("route", ["system", "env", "no_proxy"])
@pytest.mark.parametrize("stage", ["tcp", "tls", "slow_tls"])
async def test_native_route_tls_and_single_post_after_connect_failure(monkeypatch, route, stage):
    if route != "system":
        monkeypatch.setattr(_utils, "getproxies", getproxies_environment)
        monkeypatch.setenv("https_proxy", PROXY)
        monkeypatch.setenv("no_proxy", HOST if route == "no_proxy" else "")
    native = native_client()
    wire = Wire([stage, "ok"])
    http = attach(native, wire)
    # Changing discovery after construction cannot select a different route.
    monkeypatch.setattr(_utils, "getproxies", lambda: pytest.fail("rediscovered proxy during recovery"))
    try:
        result = await native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic+code", redirect_uri="https://local.invalid/cb")
    finally:
        await native.aclose()

    assert http.is_closed
    assert result["access_token"] == "synthetic-token" and isinstance(result["expires_at"], int)
    destination = (HOST, 443) if route == "no_proxy" else ("proxy.invalid", 7890)
    assert [(host, port) for host, port, _ in wire.sockets] == [destination] * 2
    assert all(0 < timeout <= 5 for _, _, timeout in wire.sockets)
    assert len(wire.connects) == (0 if route == "no_proxy" else len(wire.streams))
    assert all(stream.closed for stream in wire.streams)
    assert all(host == HOST and 0 < timeout <= 5 and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
               for ctx, host, timeout in wire.tls)
    assert len({id(ctx) for ctx, _, _ in wire.tls}) == 1
    assert len(wire.headers) == len(wire.bodies) == 1
    assert b"Authorization: Basic " + b64encode(b"synthetic-client:synthetic-password") in wire.headers[0]
    assert b"Content-Type: application/x-www-form-urlencoded;charset=UTF-8" in wire.headers[0]
    assert parse_qs(wire.bodies[0].decode()) == {"grant_type": ["authorization_code"],
        "code": ["synthetic+code"], "redirect_uri": ["https://local.invalid/cb"]}


@pytest.mark.parametrize("auth", ["client_secret_post", "none"])
async def test_native_refresh_preserves_auth_and_nonrotation(auth):
    native = native_client(auth)
    wire = Wire(["tls", "ok"])
    attach(native, wire)
    try:
        result = await native.refresh_token(GOOGLE_TOKEN_URL, refresh_token="synthetic-refresh")
    finally:
        await native.aclose()
    assert result["refresh_token"] == "synthetic-refresh"
    assert len(wire.headers) == len(wire.bodies) == 1
    assert b"Authorization:" not in wire.headers[0]
    fields = {"client_id": ["synthetic-client"], "grant_type": ["refresh_token"], "refresh_token": ["synthetic-refresh"]}
    if auth == "client_secret_post":
        fields["client_secret"] = ["synthetic-password"]
    assert parse_qs(wire.bodies[0].decode()) == fields


@pytest.mark.parametrize("stage,error,body_count", [
    ("post_headers", httpx2.ConnectError, 0), ("read", httpx2.ReadError, 1),
    ("write", httpx2.ReadError, 1), ("write_timeout", httpx2.WriteTimeout, 1),
    ("connect_read", httpx2.ReadError, 0), ("cert", httpx2.ConnectError, 0),
])
async def test_ambiguous_or_terminal_network_failure_never_reconnects(stage, error, body_count):
    native = native_client()
    wire = Wire([stage])
    attach(native, wire)
    try:
        with pytest.raises(error):
            await native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic")
    finally:
        await native.aclose()
    assert len(wire.sockets) == 1 and len(wire.bodies) == body_count


async def test_only_one_reconnect():
    native = native_client()
    wire = Wire(["tls", "tls"])
    attach(native, wire)
    try:
        with pytest.raises(httpx2.ConnectError):
            await native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic")
    finally:
        await native.aclose()
    assert len(wire.sockets) == 2 and not wire.headers and not wire.bodies


@pytest.mark.parametrize("status,exc", [(400, OAuthError), (503, httpx2.HTTPStatusError)])
async def test_native_response_error_classification_no_second_request(status, exc):
    native = native_client()
    wire = Wire(["ok"], status, {"error": "invalid_grant"})
    attach(native, wire)
    try:
        with pytest.raises(exc) as caught:
            await native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic")
    finally:
        await native.aclose()
    assert len(wire.sockets) == len(wire.bodies) == 1
    if status == 400:
        assert caught.value.error == "invalid_grant"


@pytest.mark.parametrize("stage", ["hang_tls", "hang_read"])
async def test_caller_cancellation_closes_socket_and_never_retries(stage):
    native = native_client()
    wire = Wire([stage])
    attach(native, wire)
    task = asyncio.create_task(native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic"))
    try:
        await asyncio.wait_for(wire.entered.wait(), timeout=1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert all(stream.closed for stream in wire.streams)
    finally:
        await native.aclose()
    assert len(wire.sockets) == 1 and all(stream.closed for stream in wire.streams)


async def test_shorter_deadline_covers_second_attempt_and_response_read():
    native = native_client()
    wire = Wire(["tls", "hang_read"])
    http = attach(native, wire)
    http.timeout = httpx2.Timeout(0.04)
    try:
        with anyio.fail_after(0.5):
            with pytest.raises(httpx2.TimeoutException):
                await native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic")
    finally:
        await native.aclose()
    assert len(wire.bodies) == 1
    assert 0 < wire.sockets[1][2] < wire.sockets[0][2] <= 0.04


@pytest.mark.parametrize("change", ["url", "grant", "content_type"])
async def test_unrelated_posts_use_native_default_without_trace(change):
    native = native_client()
    wire = Wire(["tls"])
    attach(native, wire)
    url = GOOGLE_TOKEN_URL + "?x" if change == "url" else GOOGLE_TOKEN_URL
    data = {"grant_type": "other" if change == "grant" else "refresh_token"}
    headers = {"Content-Type": "application/json" if change == "content_type" else
               "application/x-www-form-urlencoded;charset=UTF-8"}
    try:
        with pytest.raises(httpx2.ConnectError):
            await native._client.post(url, data=data, headers=headers)
    finally:
        await native.aclose()
    assert len(wire.sockets) == 1 and wire.sockets[0][2] == 30


async def test_custom_transport_uses_original_client_without_retry_or_close():
    calls = []

    async def fail(request):
        calls.append(request)
        raise httpx2.ConnectError("synthetic")

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(fail)) as external:
        owned_wrapper = GoogleTokenHTTP(external)
        with pytest.raises(httpx2.ConnectError):
            await owned_wrapper.post(GOOGLE_TOKEN_URL, data={"grant_type": "authorization_code"},
                                     headers={"Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"})
        assert not external.is_closed and len(calls) == 1 and "trace" not in calls[0].extensions


async def test_trace_requires_matching_cause_and_no_target_headers_including_http2():
    class Request:
        method = b"POST"

    failure = httpcore2.ConnectTimeout()
    mapped = httpx2.ConnectTimeout("synthetic")
    mapped.__cause__ = failure
    trace = _ConnectTrace()
    assert not trace.permits(mapped)
    await trace("proxy.start_tls.failed", {"exception": httpcore2.ConnectTimeout()})
    assert not trace.permits(mapped)
    await trace("proxy.start_tls.failed", {"exception": failure})
    assert trace.permits(mapped)
    await trace("http2.send_request_headers.started", {"request": Request()})
    assert not trace.permits(mapped)


async def test_original_ca_file_context_survives_reconnect(monkeypatch, tmp_path):
    import certifi

    monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
    native = native_client()
    wire = Wire(["tls", "ok"])
    http = attach(native, wire)
    original = http._transport_for_url(httpx2.URL(GOOGLE_TOKEN_URL))._pool._ssl_context
    assert original.get_ca_certs()
    # Re-creating a context from the now-invalid setting would fail outright.
    monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "nonexistent-ca-file"))
    try:
        await native.fetch_token(GOOGLE_TOKEN_URL, code="synthetic")
    finally:
        await native.aclose()
    assert len(wire.tls) == 2 and all(ctx is original for ctx, _, _ in wire.tls)


async def test_provider_does_not_manage_a_custom_oauth_factory_or_its_shared_http():
    class CustomFactory(StableGoogleProvider):
        def _create_upstream_oauth_client(self):
            return self.shared

    provider = object.__new__(CustomFactory)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(lambda req: httpx2.Response(400))) as shared:
        provider.shared = shared
        assert provider._create_upstream_oauth_client() is shared
        assert not shared.is_closed


async def test_provider_creates_disjoint_native_clients_and_pools_per_grant():
    first, second = native_client(), native_client()
    try:
        target = httpx2.URL(GOOGLE_TOKEN_URL)
        assert first._client.client is not second._client.client
        first_pool = first._client.client._transport_for_url(target)._pool
        second_pool = second._client.client._transport_for_url(target)._pool
        assert first_pool is not second_pool
        await first.aclose()
        assert not second._client.client.is_closed
    finally:
        await first.aclose()
        await second.aclose()
