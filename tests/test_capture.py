import asyncio
import json
import secrets
import socket
import threading
import time

from fastmcp import FastMCP
from fastmcp.server.auth.providers.google import GoogleProvider
import httpx
from key_value.aio.stores.memory import MemoryStore
import pytest
from starlette.testclient import TestClient

from gemini_local_mcp.capture import capture_once, create_capture_app
from gemini_local_mcp.config import Settings, Workspace


ORIGIN = "https://mcp.example.invalid"
CALLBACK = "https://oauth-redirect.googleusercontent.com/r/synthetic-capture"
INITIALIZE = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "synthetic", "version": "1"}}}
REGISTRATION = {"redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]}


def native_client():
    provider = GoogleProvider(client_id="synthetic.apps.googleusercontent.com", base_url=ORIGIN,
                              client_storage=MemoryStore(), jwt_signing_key=secrets.token_bytes(32),
                              required_scopes=["openid"], valid_scopes=["openid"], enable_cimd=False)
    return TestClient(FastMCP("Native comparison", auth=provider).http_app(
        path="/mcp", json_response=True, stateless_http=True, host_origin_protection=True,
        allowed_hosts=["mcp.example.invalid"], allowed_origins=[ORIGIN, "https://gemini.google.com"]), base_url=ORIGIN)


def test_capture_uses_native_metadata_challenge_cors_and_trailing_slash(tmp_path):
    app, provider = create_capture_app(ORIGIN, tmp_path / "pending.json")
    with TestClient(app, base_url=ORIGIN) as capture, native_client() as native:
        for path in ["/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp"]:
            actual, expected = capture.get(path), native.get(path)
            assert actual.status_code == expected.status_code == 200
            assert actual.json() == expected.json()
        metadata = capture.get("/.well-known/oauth-authorization-server").json()
        assert metadata["token_endpoint_auth_methods_supported"] == ["none"]
        assert metadata["authorization_response_iss_parameter_supported"] is True
        actual = capture.post("/mcp", json=INITIALIZE)
        expected = native.post("/mcp", json=INITIALIZE)
        assert actual.status_code == expected.status_code == 401
        assert actual.headers["www-authenticate"] == expected.headers["www-authenticate"]
        assert 'scope="openid"' in actual.headers["www-authenticate"]
        assert actual.content == expected.content == b""
        for method, path in [("GET", "/mcp"), ("POST", "/mcp/"), ("OPTIONS", "/mcp"),
                             ("OPTIONS", "/.well-known/oauth-authorization-server")]:
            headers = {"Origin": "https://gemini.google.com", "Access-Control-Request-Method": "GET"}
            actual = capture.request(method, path, headers=headers, follow_redirects=False)
            expected = native.request(method, path, headers=headers, follow_redirects=False)
            assert (actual.status_code, actual.content) == (expected.status_code, expected.content)
            for key in ["location", "allow", "access-control-allow-origin", "access-control-allow-methods"]:
                assert actual.headers.get(key) == expected.headers.get(key)
    assert not provider.captured.is_set()


async def chunks(value):
    encoded = json.dumps(value).encode()
    yield encoded[:len(encoded) // 2]
    await asyncio.sleep(0)
    yield encoded[len(encoded) // 2:]


async def test_chunked_initialize_and_dcr_use_framework_and_only_publish_a_private_proposal(tmp_path):
    candidate = tmp_path / "pending.json"
    app, provider = create_capture_app(ORIGIN, candidate)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
        initialized = await client.post("/mcp", content=chunks(INITIALIZE), headers={"Content-Type": "application/json"})
        assert initialized.request.headers["transfer-encoding"] == "chunked"
        assert initialized.status_code == 401 and "resource_metadata" in initialized.headers["www-authenticate"]
        invalid = await client.post("/register", content=chunks({**REGISTRATION, "redirect_uris": ["https://attacker.invalid/r/no"]}),
                                    headers={"Content-Type": "application/json"})
        assert invalid.status_code == 400 and not candidate.exists()
        assert not provider.captured.is_set()
        audit = tmp_path / "registration-diagnostic.json"
        assert audit.exists() and audit.stat().st_mode & 0o777 == 0o600
        diagnostic = json.loads(audit.read_text())
        assert diagnostic["provider_reached"] is True
        assert diagnostic["response_error"] == "invalid_redirect_uri"
        assert diagnostic["redirect_summaries"][0]["host"] == "attacker.invalid"
        valid = await client.post("/register", content=chunks(REGISTRATION), headers={"Content-Type": "application/json"})
        assert valid.request.headers["transfer-encoding"] == "chunked"
        assert valid.status_code == 400 and valid.json()["error"] == "invalid_redirect_uri"
        assert not {"client_id", "client_secret", "access_token", "refresh_token"}.intersection(valid.json())
        assert provider.captured.is_set()
        assert json.loads(candidate.read_text()) == {"redirect_uris": [CALLBACK]}
        assert candidate.stat().st_mode & 0o777 == 0o600
        original = candidate.read_bytes()
        await client.post("/register", json={**REGISTRATION, "redirect_uris": [CALLBACK + "-replacement"]})
        assert candidate.read_bytes() == original
        for grant in ["authorization_code", "refresh_token"]:
            token = await client.post("/token", data={"grant_type": grant, "client_id": "unregistered", "code": "synthetic",
                                                      "refresh_token": "synthetic", "code_verifier": "synthetic"})
            assert token.status_code in {400, 401} and "access_token" not in token.json()
        denied = await client.get("/authorize", params={"client_id": "unregistered", "response_type": "code"})
        assert denied.status_code in {400, 401}
        for method in ["initialize", "tools/list", "tools/call"]:
            response = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": method},
                                         headers={"Authorization": "Bearer synthetic-arbitrary"})
            assert response.status_code == 401
        assert await provider.get_client("anything") is None
        assert await provider.load_access_token("anything") is None


def test_registration_diagnostic_omits_secrets_query_values_and_response_descriptions(tmp_path):
    app, provider = create_capture_app(ORIGIN, tmp_path / "pending.json")
    canary = "synthetic-private-secret-must-not-be-logged"
    with TestClient(app, base_url=ORIGIN) as client:
        response = client.post("/register", json={**REGISTRATION, "client_secret": canary,
                               "redirect_uris": [CALLBACK + "?code=" + canary]})
        assert response.status_code == 400 and not provider.captured.is_set()
    audit = (tmp_path / "registration-diagnostic.json").read_text()
    assert canary not in audit and "error_description" not in audit
    assert json.loads(audit)["redirect_summaries"][0]["has_query"] is True


@pytest.mark.parametrize("raw_callback", [
    CALLBACK.replace(".com/", ".com:443/"),
    CALLBACK.replace("/r/", "/r/ignored/../"),
])
async def test_capture_rejects_normalized_callback_and_keeps_waiting(tmp_path, raw_callback):
    proposal = tmp_path / "pending.json"
    app, provider = create_capture_app(ORIGIN, proposal)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
        response = await client.post("/register", content=chunks({**REGISTRATION, "redirect_uris": [raw_callback]}),
                                     headers={"Content-Type": "application/json"})
        assert response.status_code == 400 and response.json()["error"] == "invalid_redirect_uri"
        assert raw_callback not in response.text
        assert not proposal.exists() and not provider.captured.is_set()
        response = await client.post("/register", json=REGISTRATION)
        assert response.status_code == 400 and provider.captured.is_set()
        assert json.loads(proposal.read_text()) == {"redirect_uris": [CALLBACK]}


@pytest.mark.parametrize("timeout", [0, 5])
def test_capture_once_returns_after_http_error_response_and_closes_loopback(tmp_path, timeout):
    root = tmp_path / "project"
    root.mkdir()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    settings = Settings("127.0.0.1", port, ORIGIN, (Workspace("test", root),))
    control = tmp_path / "control"
    control.mkdir(mode=0o700)
    candidate = control / "pending.json"
    failures = []

    def run():
        try:
            capture_once(settings, candidate, timeout=timeout)
        except BaseException as error:
            failures.append(type(error).__name__)

    thread = threading.Thread(target=run)
    thread.start()

    async def send_real_chunked_requests():
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
            deadline = time.monotonic() + 3
            while True:
                try:
                    ready = await client.get("/.well-known/oauth-authorization-server")
                    assert ready.status_code == 200
                    break
                except httpx.ConnectError:
                    if time.monotonic() >= deadline:
                        raise
                    await asyncio.sleep(0.02)
            initialized = await client.post("/mcp", content=chunks(INITIALIZE), headers={"Content-Type": "application/json"})
            assert initialized.status_code == 401
            response = await client.post("/register", content=chunks(REGISTRATION), headers={"Content-Type": "application/json"})
            assert response.request.headers["transfer-encoding"] == "chunked"
            assert response.status_code == 400 and response.json()["error"] == "invalid_redirect_uri"

    try:
        asyncio.run(send_real_chunked_requests())
        thread.join(5)
        assert not thread.is_alive() and not failures
        assert candidate.exists()
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", port)) != 0
    finally:
        thread.join(6)


def test_capture_timeout_closes_listener_without_creating_a_proposal(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    settings = Settings("127.0.0.1", port, ORIGIN, (Workspace("test", root),))
    control = tmp_path / "control"
    control.mkdir(mode=0o700)
    candidate = control / "pending.json"
    with pytest.raises(TimeoutError):
        capture_once(settings, candidate, timeout=1)
    assert not candidate.exists()
    with socket.socket() as probe:
        assert probe.connect_ex(("127.0.0.1", port)) != 0


def test_capture_uses_public_product_name(tmp_path, monkeypatch):
    names = []

    class RecordingFastMCP(FastMCP):
        def __init__(self, name, **kwargs):
            names.append(name)
            super().__init__(name, **kwargs)

    monkeypatch.setattr("gemini_local_mcp.capture.FastMCP", RecordingFastMCP)
    create_capture_app(ORIGIN, tmp_path / "pending.json")
    assert names == ["Gemini Web MCP"]
