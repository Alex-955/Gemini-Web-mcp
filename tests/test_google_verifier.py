import asyncio
from hashlib import sha256
import json
import logging
import time
from types import SimpleNamespace

import anyio
from fastmcp.server.auth import AuthContext, TokenVerificationError
from fastmcp.server.auth.providers import google
from fastmcp.server.auth.providers.google import GoogleTokenVerifier
import httpx2
import pytest

from gemini_local_mcp import google_verifier
from gemini_local_mcp.google_verifier import BoundedGoogleTokenVerifier, TOKENINFO_URL
from gemini_local_mcp.server import owner_check


VALID = {"aud": "synthetic-client", "sub": "synthetic-owner", "scope": "openid", "expires_in": "3600"}


def native(client=None, timeout=10):
    return GoogleTokenVerifier(required_scopes=["openid"], audience="synthetic-client",
                               http_client=client, timeout_seconds=timeout)


async def test_cache_hit_uses_scrubbed_copies_and_audits_without_a_request():
    token = "PRIVATE_TOKEN_CANARY"
    calls, records = [], []

    def respond(request):
        calls.append(request.url.path)
        data = VALID if request.url.path == "/tokeninfo" else {"nested": {"profile": "original"}}
        return httpx2.Response(200, json=data)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client), cache_ttl_seconds=300, audit=records.append)
        first = await verifier.verify_token(token)
        first.scopes.clear()
        first.claims["google_user_data"]["nested"]["profile"] = "modified"
        second = await verifier.verify_token(token)
        assert second.token == token and second.scopes == ["openid"]
        assert second.claims["google_user_data"]["nested"]["profile"] == "original"
        second.scopes.clear()
        assert (await verifier.verify_token(token)).scopes == ["openid"]
        assert list(verifier._cache) == [sha256(token.encode()).hexdigest()]
        assert token not in repr(verifier._cache)

    assert calls == ["/tokeninfo", "/oauth2/v2/userinfo"]
    expected = {"event": "google_tokeninfo", "outcome": "cached", "accepted": True,
                "unavailable": False, "attempts": 0, "statuses": [], "network_errors": [], "reason": "cached"}
    assert records[1:] == [expected, expected]
    assert token not in json.dumps(records)


@pytest.mark.parametrize(("lifetime", "wall_delta", "monotonic_delta"), [
    (3600, 0, 300),
    (20, 21, 1),
    (20, -10, 20),
])
async def test_cache_deadline_is_bounded_by_both_clock_and_token_expiry(
        monkeypatch, lifetime, wall_delta, monotonic_delta):
    clock = SimpleNamespace(wall=int(time.time()), monotonic=1000.0)
    wall_clock = SimpleNamespace(time=lambda: clock.wall)
    monkeypatch.setattr(google_verifier, "time", wall_clock)
    monkeypatch.setattr(google, "time", wall_clock)
    monkeypatch.setattr(google_verifier, "anyio", SimpleNamespace(
        current_time=lambda: clock.monotonic, fail_after=anyio.fail_after,
        get_cancelled_exc_class=anyio.get_cancelled_exc_class, sleep=anyio.sleep,
    ))
    rejected = False

    def respond(request):
        if rejected:
            return httpx2.Response(401, json={})
        data = {**VALID, "expires_in": str(lifetime)} if request.url.path == "/tokeninfo" else {}
        return httpx2.Response(200, json=data)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client), cache_ttl_seconds=300)
        assert await verifier.verify_token("synthetic") is not None
        rejected = True
        assert await verifier.verify_token("synthetic") is not None
        clock.wall += wall_delta
        clock.monotonic += monotonic_delta
        assert await verifier.verify_token("synthetic") is None
        assert not verifier._cache


@pytest.mark.parametrize("failure", ["invalid", "expired", "network"])
async def test_cache_ignores_invalid_expired_and_unavailable_results(failure):
    failed = True

    def respond(request):
        if request.url.path != "/tokeninfo":
            return httpx2.Response(200, json={})
        if failed and failure == "network":
            raise httpx2.ConnectError("synthetic offline", request=request)
        if failed and failure == "invalid":
            return httpx2.Response(401, json={})
        return httpx2.Response(200, json={**VALID, "expires_in": "-1"} if failed else VALID)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client), cache_ttl_seconds=300, max_attempts=1)
        if failure == "network":
            with pytest.raises(TokenVerificationError):
                await verifier.verify_token("synthetic")
        else:
            await verifier.verify_token("synthetic")
        assert not verifier._cache
        failed = False
        assert await verifier.verify_token("synthetic") is not None
        assert len(verifier._cache) == 1


async def test_cache_is_bounded_and_invalidation_is_token_specific():
    calls = []

    def respond(request):
        if request.url.path == "/tokeninfo":
            calls.append(request.headers["authorization"])
            return httpx2.Response(200, json=VALID)
        return httpx2.Response(200, json={})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client), cache_ttl_seconds=300)
        for index in range(65):
            assert await verifier.verify_token(f"synthetic-{index}") is not None
        assert len(verifier._cache) == 64
        assert sha256(b"synthetic-0").hexdigest() not in verifier._cache
        verifier.invalidate("synthetic-32")
        assert await verifier.verify_token("synthetic-64") is not None
        assert len(calls) == 65
        assert await verifier.verify_token("synthetic-32") is not None
        assert calls.count("Bearer synthetic-32") == 2
        verifier.clear_cache()
        assert not verifier._cache
        assert await verifier.verify_token("synthetic-64") is not None
        assert calls.count("Bearer synthetic-64") == 2


@pytest.mark.parametrize("lifetime", [True, None, -1, 300.01, float("nan"), float("inf")])
def test_cache_rejects_invalid_lifetime(lifetime):
    with pytest.raises(ValueError, match="cache lifetime"):
        BoundedGoogleTokenVerifier(native(), cache_ttl_seconds=lifetime)


async def test_connect_error_recovers_once_without_logging_sensitive_exception_or_closing_external_client(caplog):
    calls = []
    records = []

    async def respond(request):
        calls.append(request.url.path)
        if request.url.path == "/tokeninfo" and calls.count("/tokeninfo") == 1:
            raise httpx2.ConnectError("PRIVATE_EXCEPTION_CANARY secret token header", request=request)
        return httpx2.Response(200, json=VALID if request.url.path == "/tokeninfo" else {})

    caplog.set_level(logging.DEBUG)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client), audit=records.append)
        result = await verifier.verify_token("PRIVATE_TOKEN_CANARY")
        assert result is not None and result.claims["sub"] == "synthetic-owner"
        assert calls.count("/tokeninfo") == 2 and calls.count("/oauth2/v2/userinfo") == 1
        assert not client.is_closed
    assert records[-1]["accepted"] is True and records[-1]["attempts"] == 2
    assert records[-1]["network_errors"] == ["connect_error"]
    assert "PRIVATE_EXCEPTION_CANARY" not in caplog.text
    assert "PRIVATE_TOKEN_CANARY" not in caplog.text + json.dumps(records)


@pytest.mark.parametrize("status", [429, 500, 503])
async def test_temporary_http_status_retries_only_tokeninfo_get(status):
    requests = []

    def respond(request):
        requests.append((request.method, request.url.path))
        if request.url.path == "/tokeninfo" and requests.count(("GET", "/tokeninfo")) == 1:
            return httpx2.Response(status, json={"error": "temporary"})
        return httpx2.Response(200, json=VALID if request.url.path == "/tokeninfo" else {})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        assert await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic") is not None
    assert requests == [("GET", "/tokeninfo"), ("GET", "/tokeninfo"), ("GET", "/oauth2/v2/userinfo")]


@pytest.mark.parametrize("status", [400, 401, 403])
async def test_explicit_invalid_http_response_is_not_retried(status):
    calls = []

    def respond(request):
        calls.append(request.url.path)
        return httpx2.Response(status, json={"error": "invalid_token"})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        assert await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic") is None
    assert calls == ["/tokeninfo"]


@pytest.mark.parametrize("change", [{"aud": "wrong-client"}, {"sub": ""}, {"scope": "email"}])
async def test_native_audience_subject_and_scope_rejections_are_preserved_without_retry(change):
    calls = []

    def respond(request):
        calls.append(request.url.path)
        return httpx2.Response(200, json={**VALID, **change})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        assert await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic") is None
    assert calls == ["/tokeninfo"]


async def test_verified_stranger_remains_rejected_by_the_pinned_owner_rule():
    def respond(request):
        return httpx2.Response(200, json={**VALID, "sub": "synthetic-stranger"} if request.url.path == "/tokeninfo" else {})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        token = await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic")
    assert token is not None
    assert owner_check("synthetic-owner")(AuthContext(token=token, component=None)) is False


@pytest.mark.parametrize("slow", [False, True])
async def test_deadline_covers_request_and_backoff_without_accepting_or_extending_budget(slow):
    calls = []

    async def respond(request):
        calls.append(request.url.path)
        if slow:
            await anyio.sleep(1)
        raise httpx2.ConnectError("private detail", request=request)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client, timeout=0.05))
        started = time.monotonic()
        with pytest.raises(TokenVerificationError, match="^Google token verification temporarily unavailable$"):
            await verifier.verify_token("synthetic")
        assert time.monotonic() - started < 0.18
        assert calls == ["/tokeninfo"]
        assert not client.is_closed


async def test_cancellation_propagates_and_task_local_attempt_state_is_not_reused():
    first = asyncio.Event()
    calls = []

    def respond(request):
        calls.append(request.url.path)
        if len(calls) == 1:
            first.set()
            raise httpx2.ConnectError("private detail", request=request)
        return httpx2.Response(200, json=VALID if request.url.path == "/tokeninfo" else {})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client))
        task = asyncio.create_task(verifier.verify_token("synthetic"))
        await first.wait()
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert calls == ["/tokeninfo"]
        assert await verifier.verify_token("synthetic") is not None
        assert not client.is_closed


async def test_default_clients_are_per_call_and_closed_even_on_deadline(monkeypatch):
    actual_client = httpx2.AsyncClient
    clients = []
    slow = False

    async def respond(request):
        if slow:
            await anyio.sleep(1)
        return httpx2.Response(200, json=VALID if request.url.path == "/tokeninfo" else {})

    def factory(**kwargs):
        client = actual_client(transport=httpx2.MockTransport(respond), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(google_verifier.httpx2, "AsyncClient", factory)
    verifier = BoundedGoogleTokenVerifier(native(timeout=0.1))
    assert all(value is not None for value in await asyncio.gather(
        verifier.verify_token("synthetic-one"), verifier.verify_token("synthetic-two")))
    assert len(clients) == 2 and all(client.is_closed for client in clients)
    slow = True
    with pytest.raises(TokenVerificationError):
        await verifier.verify_token("synthetic-three")
    assert len(clients) == 3 and all(client.is_closed for client in clients)


@pytest.mark.parametrize("outcome", ["recovered", "unavailable", "deadline"])
async def test_owned_retries_use_fresh_clients_within_the_same_budget(monkeypatch, outcome):
    actual_client = httpx2.AsyncClient
    clients, records, attempts = [], [], []
    revoked = False
    monkeypatch.setattr(google_verifier, "RETRY_BACKOFF_SECONDS", 0.01)

    async def respond(request):
        if request.url.path != "/tokeninfo":
            return httpx2.Response(200, json={})
        attempts.append(request.extensions["timeout"]["connect"])
        if revoked:
            return httpx2.Response(401, json={"error": "invalid_token"})
        if len(attempts) <= 2 or outcome == "unavailable":
            raise httpx2.ConnectError("synthetic transport failure", request=request)
        if outcome == "deadline":
            await anyio.sleep(2)
        return httpx2.Response(200, json=VALID)

    def factory(**kwargs):
        assert all(client.is_closed for client in clients)
        client = actual_client(transport=httpx2.MockTransport(respond), **kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(google_verifier.httpx2, "AsyncClient", factory)
    verifier = BoundedGoogleTokenVerifier(native(timeout=0.3), audit=records.append, max_attempts=3)
    started = time.monotonic()
    if outcome == "recovered":
        assert await verifier.verify_token("synthetic") is not None
    else:
        with pytest.raises(TokenVerificationError):
            await verifier.verify_token("synthetic")
    assert len(attempts) == len(clients) == records[-1]["attempts"] == 3
    assert all(client.is_closed for client in clients)
    assert all(0 < timeout <= 0.3 for timeout in attempts)
    if outcome == "deadline":
        assert records[-1]["reason"] == "deadline" and time.monotonic() - started < 1
    if outcome == "recovered":
        revoked = True
        assert await verifier.verify_token("synthetic") is None
        assert len(clients) == 4 and records[-1]["statuses"] == [401]


async def test_unwrapped_native_verifier_baseline_folds_transient_outage_into_invalid():
    statuses = []

    def respond(request):
        if request.url.path == "/tokeninfo":
            status = 200 if not statuses else 503
            statuses.append(status)
            return httpx2.Response(status, json=VALID if status == 200 else {"error": "temporary"})
        return httpx2.Response(200, json={})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = native(client)
        assert await verifier.verify_token("same-synthetic-access") is not None
        assert await verifier.verify_token("same-synthetic-access") is None
    assert statuses == [200, 503]


async def test_unclassified_proxy_failure_is_unavailable_but_not_retried():
    calls = []

    def respond(request):
        calls.append(request.url.path)
        raise httpx2.ProxyError("PRIVATE_PROXY_DETAIL", request=request)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        with pytest.raises(TokenVerificationError):
            await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic")
    assert calls == ["/tokeninfo"]


async def test_concurrent_success_and_failure_keep_independent_attempt_state():
    counts = {"good": 0, "bad": 0}
    records = []

    async def respond(request):
        if request.url.path != "/tokeninfo":
            return httpx2.Response(200, json={})
        name = "bad" if request.headers["authorization"].endswith("bad") else "good"
        counts[name] += 1
        await asyncio.sleep(0.01)
        return httpx2.Response(503, json={}) if name == "bad" else httpx2.Response(200, json=VALID)

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = BoundedGoogleTokenVerifier(native(client), audit=records.append)
        good, bad = await asyncio.gather(verifier.verify_token("good"), verifier.verify_token("bad"), return_exceptions=True)
        assert good is not None and not isinstance(good, Exception)
        assert isinstance(bad, TokenVerificationError)
        assert not client.is_closed
    assert counts == {"good": 1, "bad": 2}
    assert sorted(record["outcome"] for record in records) == ["accepted", "unavailable"]


async def test_shorter_external_client_timeouts_are_not_increased():
    seen = []

    def respond(request):
        seen.append(request.extensions["timeout"])
        return httpx2.Response(200, json=VALID if request.url.path == "/tokeninfo" else {})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond), timeout=0) as client:
        assert await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic") is not None
    assert seen and all(all(value == 0 for value in phases.values()) for phases in seen)


async def test_proxy_tls_stall_leaves_time_for_tokeninfo_retry():
    import httpcore2

    handshakes = []
    records = []
    connect_reply = b"HTTP/1.1 200 Connection Established\r\n\r\n"

    class ProxyStream(httpcore2.AsyncMockStream):
        async def start_tls(self, ssl_context, server_hostname, timeout=None):
            handshakes.append((server_hostname, timeout))
            if len(handshakes) == 1:
                # Honor the actual timeout that httpcore gives the proxy tunnel
                # handshake. The old behavior hits the outer deadline here.
                await anyio.sleep(timeout)
                await self.aclose()
                raise httpcore2.ConnectTimeout("synthetic TLS stall")
            return self

    class ProxyBackend(httpcore2.AsyncNetworkBackend):
        async def connect_tcp(self, host, port, **kwargs):
            assert (host, port) == ("synthetic-proxy.invalid", 7890)
            body = json.dumps(VALID if len(handshakes) < 2 else {}).encode()
            reply = f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
            return ProxyStream([connect_reply, reply])

    async with httpx2.AsyncClient(proxy="http://synthetic-proxy.invalid:7890", timeout=10) as client:
        pool = client._transport_for_url(httpx2.URL(TOKENINFO_URL))._pool
        pool._network_backend = ProxyBackend()
        verified = await BoundedGoogleTokenVerifier(native(client), audit=records.append).verify_token("synthetic")

    assert verified is not None and verified.claims["sub"] == "synthetic-owner"
    assert [host for host, _ in handshakes] == ["oauth2.googleapis.com", "oauth2.googleapis.com", "www.googleapis.com"]
    assert handshakes[0][1] == 5 and 0 < handshakes[1][1] < 5
    assert records[0]["attempts"] == 2 and records[0]["network_errors"] == ["connect_timeout"]


@pytest.mark.parametrize("original_connect", [2.0, 8.0])
async def test_only_tokeninfo_connect_is_capped(original_connect):
    observed = {}

    async def reply(request):
        observed[request.url.path] = request.extensions["timeout"]
        return httpx2.Response(200, json=VALID if request.url.path == "/tokeninfo" else {})

    original = httpx2.Timeout(connect=original_connect, read=7, write=6, pool=8)
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(reply), timeout=original) as client:
        assert await BoundedGoogleTokenVerifier(native(client)).verify_token("synthetic") is not None

    assert observed == {
        "/tokeninfo": {"connect": min(original_connect, 5), "read": 7, "write": 6, "pool": 8},
        "/oauth2/v2/userinfo": {"connect": original_connect, "read": 7, "write": 6, "pool": 8},
    }
