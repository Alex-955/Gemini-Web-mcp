"""Exercise the actual FastMCP HTTP OAuth flow with a synthetic Google upstream."""

import asyncio
from base64 import urlsafe_b64encode
from contextlib import asynccontextmanager
import hashlib
import json
import re
import secrets
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from cryptography.fernet import Fernet
from fastmcp import FastMCP
from fastmcp.server.auth.oauth_proxy.upstream import AsyncOAuth2Client
import httpx
import httpx2
from key_value.aio.stores.filetree import FileTreeStore
from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
import pytest

from gemini_local_mcp import remote_auth
from gemini_local_mcp.remote_auth import StableGoogleProvider


ORIGIN = "https://mcp.example.invalid"
CALLBACK = "https://oauth-redirect.googleusercontent.com/r/synthetic-gemini"


class SyntheticGoogle:
    def __init__(self):
        self.challenge = None
        self.access = {}
        self.calls = []
        self.reject_refresh = False
        self.unavailable = False
        self.refresh_lifetime = None
        self.access_lifetime = 3600
        self.refresh_started = None
        self.release_refresh = None

    async def respond(self, request):
        self.calls.append((request.method, request.url.path))
        if request.url.path == "/token":
            data = {key: value[0] for key, value in parse_qs(request.content.decode()).items()}
            assert request.headers["authorization"].startswith("Basic ")
            if data["grant_type"] == "authorization_code":
                assert data["redirect_uri"] == ORIGIN + "/auth/callback"
                challenge = urlsafe_b64encode(hashlib.sha256(data["code_verifier"].encode()).digest()).decode().rstrip("=")
                assert challenge == self.challenge
            else:
                assert data["refresh_token"] == "synthetic-upstream-refresh"
                if self.unavailable:
                    return httpx2.Response(503, json={"error": "temporarily_unavailable"})
                if self.refresh_started is not None:
                    self.refresh_started.set()
                    await self.release_refresh.wait()
                if self.reject_refresh:
                    return httpx2.Response(400, json={"error": "invalid_grant"})
            access = "synthetic-upstream-access-" + str(len(self.access))
            self.access[access] = "synthetic-owner"
            body = {"access_token": access, "token_type": "Bearer", "expires_in": self.access_lifetime, "scope": "openid"}
            if data["grant_type"] == "authorization_code":
                body["refresh_token"] = "synthetic-upstream-refresh"
                if self.refresh_lifetime is not None:
                    body["refresh_expires_in"] = self.refresh_lifetime
            return httpx2.Response(200, json=body)
        if request.url.path == "/tokeninfo":
            access = request.headers.get("authorization", "").removeprefix("Bearer ")
            if access not in self.access:
                return httpx2.Response(400, json={"error": "invalid_token"})
            return httpx2.Response(200, json={"aud": "synthetic.apps.googleusercontent.com", "sub": self.access[access],
                                               "scope": "openid", "expires_in": str(self.access_lifetime)})
        return httpx2.Response(200, json={})


class FixtureProvider(StableGoogleProvider):
    def __init__(self, google, **kwargs):
        self.google = google
        super().__init__(**kwargs)

    def _create_upstream_oauth_client(self):
        client = AsyncOAuth2Client(client_id=self._upstream_client_id, client_secret="synthetic-secret")
        # Keep the production form encoding, Basic auth, response parsing, and
        # no-rotation upstream semantics; replace only HTTP transport.
        client._client = httpx2.AsyncClient(transport=httpx2.MockTransport(self.google.respond))
        return client


class Harness:
    def __init__(self, tmp_path, access_ttl=900, idle=365 * 86400, auth_audit_file=None, tokeninfo_attempts=2,
                 cache_seconds=0):
        self.path = tmp_path / "encrypted-oauth"
        self.key = Fernet.generate_key()
        self.signing = secrets.token_urlsafe(48)
        self.google = SyntheticGoogle()
        self.access_ttl = access_ttl
        self.idle = idle
        self.auth_audit_file = auth_audit_file
        self.tokeninfo_attempts = tokeninfo_attempts
        self.cache_seconds = cache_seconds
        self.last_authorization_code = None

    @asynccontextmanager
    async def connect(self):
        async with httpx2.AsyncClient(transport=httpx2.MockTransport(self.google.respond)) as verifier_http:
            provider = FixtureProvider(
                self.google, client_id="synthetic.apps.googleusercontent.com", client_secret="synthetic-secret",
                base_url=ORIGIN, required_scopes=["openid"], valid_scopes=["openid"],
                allowed_client_redirect_uris=[CALLBACK], jwt_signing_key=self.signing,
                client_storage=FernetEncryptionWrapper(key_value=FileTreeStore(data_directory=self.path),
                                                       fernet=Fernet(self.key), raise_on_decryption_error=True),
                http_client=verifier_http, enable_cimd=False, refresh_idle_seconds=self.idle,
                fastmcp_access_token_expiry_seconds=self.access_ttl,
                auth_audit_file=self.auth_audit_file,
                token_verification_max_attempts=self.tokeninfo_attempts,
                token_verification_cache_seconds=self.cache_seconds,
            )
            mcp = FastMCP("Synthetic OAuth acceptance", auth=provider)

            @mcp.tool
            def ping() -> str:
                return "synthetic"

            app = mcp.http_app(path="/mcp", stateless_http=True, json_response=True)
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as http:
                    yield provider, http

    async def register(self, http):
        response = await http.post("/register", json={"redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none",
                                                      "grant_types": ["authorization_code", "refresh_token"],
                                                      "response_types": ["code"]})
        assert response.status_code == 201
        return response.json()["client_id"]

    async def begin_link(self, http, *, state="synthetic-gemini-state"):
        client_id = await self.register(http)
        verifier = secrets.token_urlsafe(48)
        challenge = urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        response = await http.get("/authorize", params={
            "client_id": client_id, "redirect_uri": CALLBACK, "response_type": "code", "scope": "openid",
            "code_challenge": challenge, "code_challenge_method": "S256", "state": state,
            "resource": ORIGIN + "/mcp",
        })
        assert response.status_code == 302
        consent_url = response.headers["location"]
        page = await http.get(consent_url)
        assert page.status_code == 200
        hidden = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', page.text))
        response = await http.post(consent_url, data={**hidden, "action": "approve"})
        assert response.status_code == 302
        upstream = parse_qs(urlsplit(response.headers["location"]).query)
        assert upstream["client_id"] == ["synthetic.apps.googleusercontent.com"]
        self.google.challenge = upstream["code_challenge"][0]
        response = await http.get("/auth/callback", params={"code": "synthetic-google-code", "state": upstream["state"][0]})
        assert response.status_code == 302
        callback = parse_qs(urlsplit(response.headers["location"]).query)
        assert callback["state"] == [state]
        self.last_authorization_code = callback["code"][0]
        data = {"grant_type": "authorization_code", "client_id": client_id, "code": callback["code"][0],
                "redirect_uri": CALLBACK, "code_verifier": verifier}
        return client_id, data

    async def link(self, http, *, wrong_verifier=False, state="synthetic-gemini-state"):
        client_id, data = await self.begin_link(http, state=state)
        if wrong_verifier:
            denied = await http.post("/token", data={**data, "code_verifier": "wrong-verifier"})
            assert denied.status_code == 401 and denied.json()["error"] == "invalid_grant"
        response = await http.post("/token", data=data)
        assert response.status_code == 200, response.text
        return client_id, response.json()


async def refresh(http, client_id, token, **extra):
    return await http.post("/token", data={"grant_type": "refresh_token", "client_id": client_id,
                                           "refresh_token": token, **extra})


async def tools(http, token):
    return await http.post("/mcp", headers={"Authorization": "Bearer " + token,
                                           "Accept": "application/json, text/event-stream"},
                           json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})


async def test_full_oauth_pkce_expiry_refresh_reuse_and_encrypted_restart(tmp_path):
    harness = Harness(tmp_path, access_ttl=4)
    async with harness.connect() as (provider, http):
        metadata = (await http.get("/.well-known/oauth-authorization-server")).json()
        assert metadata["revocation_endpoint"] == ORIGIN + "/revoke"
        client_id, tokens = await harness.link(http, wrong_verifier=True)
        stable = tokens["refresh_token"]
        assert stable.startswith("gmr1.")
        assert (await tools(http, tokens["access_token"])).status_code == 200
        claims = provider.jwt_issuer.verify_token(tokens["access_token"])
        await asyncio.sleep(max(0, claims["exp"] - time.time()) + 0.1)
        assert (await tools(http, tokens["access_token"])).status_code == 401
        refreshed = await refresh(http, client_id, stable)
        assert refreshed.status_code == 200
        assert refreshed.json()["refresh_token"] == stable
        assert (await tools(http, refreshed.json()["access_token"])).status_code == 200
        # Simulate a lost token response. Retrying the exact original handle works.
        assert (await refresh(http, client_id, stable)).json()["refresh_token"] == stable
    async with harness.connect() as (_, http):
        refreshed = await refresh(http, client_id, stable)
        assert refreshed.status_code == 200
        assert refreshed.json()["refresh_token"] == stable
        assert (await tools(http, refreshed.json()["access_token"])).status_code == 200
    contents = b"".join(path.read_bytes() for path in harness.path.rglob("*") if path.is_file())
    assert b"synthetic-upstream-refresh" not in contents and stable.encode() not in contents
    assert ("POST", "/token") in harness.google.calls and ("GET", "/tokeninfo") in harness.google.calls


@pytest.mark.parametrize("upstream_lifetime", [90, 7200])
async def test_one_hour_jwt_cap_at_first_issue_and_refresh(tmp_path, upstream_lifetime):
    harness = Harness(tmp_path, access_ttl=3600)
    harness.google.access_lifetime = upstream_lifetime
    async with harness.connect() as (provider, http):
        client_id, tokens = await harness.link(http)
        renewed = await refresh(http, client_id, tokens["refresh_token"])
        assert renewed.status_code == 200
        maximum = min(3600, upstream_lifetime)
        for result in (tokens, renewed.json()):
            claims = provider.jwt_issuer.verify_token(result["access_token"])
            assert maximum - 2 <= result["expires_in"] <= maximum
            assert claims["exp"] - claims["iat"] == result["expires_in"]
            assert (await tools(http, result["access_token"])).status_code == 200


@pytest.mark.parametrize("revoke_access", [False, True])
async def test_http_revocation_checks_client_and_invalidates_every_access_and_refresh(tmp_path, revoke_access):
    harness = Harness(tmp_path)
    async with harness.connect() as (_, http):
        client_id, tokens = await harness.link(http)
        stranger = await harness.register(http)
        renewed = (await refresh(http, client_id, tokens["refresh_token"])).json()
        token = renewed["access_token"] if revoke_access else tokens["refresh_token"]
        denied = await http.post("/revoke", data={"client_id": stranger, "token": token})
        # RFC 7009 conceals unknown tokens, including another client's token.
        assert denied.status_code == 200
        assert (await tools(http, renewed["access_token"])).status_code == 200
        revoked = await http.post("/revoke", data={"client_id": client_id, "token": token})
        assert revoked.status_code == 200, revoked.text
        for access in [tokens["access_token"], renewed["access_token"]]:
            assert (await tools(http, access)).status_code == 401
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 401
    async with harness.connect() as (_, http):
        assert (await tools(http, renewed["access_token"])).status_code == 401
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 401


async def test_upstream_token_cache_is_invalidated_by_rotation_and_http_revocation(tmp_path):
    harness = Harness(tmp_path, cache_seconds=300)
    async with harness.connect() as (provider, http):
        client_id, tokens = await harness.link(http)
        assert (await tools(http, tokens["access_token"])).status_code == 200
        first = hashlib.sha256(b"synthetic-upstream-access-0").hexdigest()
        second = hashlib.sha256(b"synthetic-upstream-access-1").hexdigest()
        cache = provider._token_validator._cache
        assert set(cache) == {first}

        calls = harness.google.calls.count(("GET", "/tokeninfo"))
        assert (await tools(http, tokens["access_token"])).status_code == 200
        assert harness.google.calls.count(("GET", "/tokeninfo")) == calls

        result = await refresh(http, client_id, tokens["refresh_token"])
        assert result.status_code == 200
        access = result.json()["access_token"]
        assert set(cache) == {second}
        assert (await tools(http, access)).status_code == 200
        assert harness.google.calls.count(("GET", "/tokeninfo")) == calls + 1

        revoked = await http.post("/revoke", data={"client_id": client_id, "token": tokens["refresh_token"]})
        assert revoked.status_code == 200
        assert not cache
        assert (await tools(http, tokens["access_token"])).status_code == 401
        assert (await tools(http, access)).status_code == 401
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 401
        assert harness.google.calls.count(("GET", "/tokeninfo")) == calls + 1


async def test_stable_handle_slides_expires_and_rejects_scope_or_client_expansion(tmp_path, monkeypatch):
    harness = Harness(tmp_path, idle=10)
    now = time.time()
    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(remote_auth, "time", clock)
    async with harness.connect() as (_, http):
        client_id, tokens = await harness.link(http)
        stable = tokens["refresh_token"]
        stranger = await harness.register(http)
        assert (await refresh(http, stranger, stable)).status_code == 401
        assert (await refresh(http, client_id, stable, scope="openid email")).json()["error"] == "invalid_scope"
        now += 6
        assert (await refresh(http, client_id, stable)).status_code == 200
        now += 6  # Past the original deadline, inside the extended deadline.
        assert (await refresh(http, client_id, stable)).status_code == 200
        now += 11
        assert (await refresh(http, client_id, stable)).json()["error"] == "invalid_grant"


async def test_refresh_in_flight_cannot_restore_a_revoked_session(tmp_path):
    harness = Harness(tmp_path)
    async with harness.connect() as (_, http):
        client_id, tokens = await harness.link(http)
        harness.google.refresh_started = asyncio.Event()
        harness.google.release_refresh = asyncio.Event()
        pending = asyncio.create_task(refresh(http, client_id, tokens["refresh_token"]))
        await asyncio.wait_for(harness.google.refresh_started.wait(), timeout=5)
        revoke = asyncio.create_task(http.post("/revoke", data={"client_id": client_id, "token": tokens["refresh_token"]}))
        harness.google.release_refresh.set()
        refreshed, revoked = await asyncio.gather(pending, revoke)
        assert refreshed.status_code == 200 and revoked.status_code == 200
        assert (await tools(http, refreshed.json()["access_token"])).status_code == 401
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 401


async def test_upstream_revocation_ends_local_link(tmp_path):
    harness = Harness(tmp_path)
    async with harness.connect() as (_, http):
        client_id, tokens = await harness.link(http)
        harness.google.reject_refresh = True
        failed = await refresh(http, client_id, tokens["refresh_token"])
        assert failed.status_code == 401 and failed.json()["error"] == "invalid_grant"
        assert (await tools(http, tokens["access_token"])).status_code == 401


async def test_transient_upstream_failure_preserves_the_same_refresh_credential(tmp_path):
    harness = Harness(tmp_path)
    async with harness.connect() as (_, http):
        client_id, tokens = await harness.link(http)
        harness.google.unavailable = True
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 503
        harness.google.unavailable = False
        recovered = await refresh(http, client_id, tokens["refresh_token"])
        assert recovered.status_code == 200
        assert recovered.json()["refresh_token"] == tokens["refresh_token"]


async def test_real_upstream_refresh_expiry_is_an_upper_bound(tmp_path, monkeypatch):
    harness = Harness(tmp_path, idle=30)
    harness.google.refresh_lifetime = 10
    now = time.time()
    monkeypatch.setattr(remote_auth, "time", SimpleNamespace(time=lambda: now))
    async with harness.connect() as (_, http):
        client_id, tokens = await harness.link(http)
        now += 6
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 200
        now += 5
        assert (await refresh(http, client_id, tokens["refresh_token"])).status_code == 401


async def test_public_revocation_keeps_cors_and_streamed_body_limit(tmp_path):
    harness = Harness(tmp_path)
    async with harness.connect() as (_, http):
        preflight = await http.options("/revoke", headers={"Origin": "https://gemini.google.com",
                                                          "Access-Control-Request-Method": "POST"})
        assert preflight.status_code == 200
        assert preflight.headers["access-control-allow-origin"] == "*"

        async def oversized():
            for _ in range(5):
                yield b"x" * (1024 * 1024)

        response = await http.post("/revoke", content=oversized(),
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        assert response.status_code == 413


async def test_callback_audit_records_only_structure_for_complex_state_and_real_flow(tmp_path):
    private = tmp_path / "private-audit"
    private.mkdir(mode=0o700)
    audit = private / "callback.jsonl"
    harness = Harness(tmp_path, auth_audit_file=audit)
    state = "PRIVATE_STATE_CANARY+/= &?%#中文😀" + '{"next":"https://example.invalid/a?x=1&y=2"}'
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http, state=state)
        assert (await tools(http, tokens["access_token"])).status_code == 200
        original = audit.read_bytes()
        # Anonymous callbacks never produce an audit record, even if they carry
        # arbitrary state/code values. They still get the original native error.
        denied = await http.get("/auth/callback", params={"state": "unknown-audit-noise", "code": "secret-noise"})
        assert denied.status_code == 400 and audit.read_bytes() == original
    text = audit.read_text()
    records = [json.loads(line) for line in text.splitlines()]
    callback_records = [record for record in records if "response_status" in record]
    assert len(callback_records) == 1
    record = callback_records[0]
    assert record["response_status"] == 302
    assert record["timestamp_utc"].endswith("+00:00")
    assert record["parameter_names"] == ["code", "iss", "state"]
    for name, value in record.items():
        if name not in {"timestamp_utc", "response_status", "parameter_names", "error_present", "unknown_parameters_present"}:
            assert value is True, name
    assert record["error_present"] is False and record["unknown_parameters_present"] is False
    assert audit.stat().st_mode & 0o777 == 0o600
    for canary in [state, "PRIVATE_STATE_CANARY", "synthetic-google-code", "synthetic-upstream-access",
                   "synthetic-upstream-refresh", "synthetic-secret", harness.last_authorization_code,
                   tokens["access_token"], tokens["refresh_token"], ORIGIN, CALLBACK]:
        assert canary not in text


@pytest.mark.parametrize("unsafe", ["parent", "parent_symlink", "mode", "symlink", "hardlink", "full"])
async def test_unsafe_or_full_callback_audit_file_cannot_change_authentication(tmp_path, unsafe):
    private = tmp_path / "private-audit"
    private.mkdir(mode=0o700)
    audit = private / "callback.jsonl"
    sentinel = b"existing-private-audit\n"
    target = None
    if unsafe == "parent":
        private.chmod(0o755)
    elif unsafe == "parent_symlink":
        real_parent = tmp_path / "real-audit-parent"
        private.rename(real_parent)
        private.symlink_to(real_parent, target_is_directory=True)
    elif unsafe == "symlink":
        target = private / "target"
        target.write_bytes(sentinel)
        target.chmod(0o600)
        audit.symlink_to(target)
    else:
        audit.write_bytes(b"x" * (remote_auth.AUTH_AUDIT_MAX_BYTES - 1) if unsafe == "full" else sentinel)
        audit.chmod(0o644 if unsafe == "mode" else 0o600)
        if unsafe == "hardlink":
            target = private / "target"
            import os
            os.link(audit, target)
    previous = audit.read_bytes() if audit.exists() else None
    harness = Harness(tmp_path, auth_audit_file=audit)
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http)
        assert (await tools(http, tokens["access_token"])).status_code == 200
    assert (audit.read_bytes() if audit.exists() else None) == previous
    if target is not None:
        assert target.read_bytes() == sentinel


@pytest.mark.parametrize("stage", ["write", "parse"])
async def test_callback_audit_exception_never_changes_original_oauth_response(tmp_path, monkeypatch, caplog, stage):
    private = tmp_path / "private-audit"
    private.mkdir(mode=0o700)
    audit = private / "callback.jsonl"

    def fail(*_args, **_kwargs):
        raise OSError("PRIVATE_EXCEPTION_CANARY")

    monkeypatch.setattr(remote_auth, "_append_auth_audit" if stage == "write" else "urlsplit", fail)
    harness = Harness(tmp_path, auth_audit_file=audit)
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http)
        assert (await tools(http, tokens["access_token"])).status_code == 200
    if stage == "write":
        assert not audit.exists()
    else:
        assert all("response_status" not in json.loads(line) for line in audit.read_text().splitlines())
    assert "PRIVATE_EXCEPTION_CANARY" not in caplog.text


class _GoogleWithOidcDetails(SyntheticGoogle):
    """Exercise OIDC/profile fields that the original minimal fixture omitted."""

    def __init__(self, token_scope="openid", tokeninfo_scope="openid", include_id_token=True):
        super().__init__()
        self.token_scope = token_scope
        self.tokeninfo_scope = tokeninfo_scope
        self.include_id_token = include_id_token
        self.tokeninfo_statuses = []
        self.fail_tokeninfo_after = None

    async def respond(self, request):
        if (request.url.path == "/tokeninfo" and self.fail_tokeninfo_after is not None
                and len(self.tokeninfo_statuses) >= self.fail_tokeninfo_after):
            self.tokeninfo_statuses.append(503)
            return httpx2.Response(503, json={"error": "temporarily_unavailable"})
        response = await super().respond(request)
        if response.status_code != 200:
            return response
        data = response.json()
        if request.url.path == "/token":
            data["scope"] = self.token_scope
            if self.include_id_token:
                # This value must remain unused: GoogleProvider authenticates
                # the access token via tokeninfo, rather than trusting id_token.
                data["id_token"] = "synthetic-id-token-with-different-subject.must-not-be-used"
        elif request.url.path == "/tokeninfo":
            self.tokeninfo_statuses.append(200)
            data.update(scope=self.tokeninfo_scope, email="synthetic@example.invalid", email_verified="true",
                        azp="synthetic.apps.googleusercontent.com", access_type="offline")
        elif request.url.path.endswith("/userinfo"):
            data = {"id": "synthetic-owner", "name": "Synthetic Owner", "email": "synthetic@example.invalid",
                    "verified_email": True, "picture": "https://example.invalid/synthetic.png"}
        return httpx2.Response(200, json=data)


@pytest.mark.parametrize("token_scope,tokeninfo_scope,include_id_token", [
    ("openid", "openid", True),
    ("openid", "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile", True),
    ("openid https://www.googleapis.com/auth/userinfo.email", "openid https://www.googleapis.com/auth/userinfo.email", True),
    ("openid", "openid", False),
])
async def test_realistic_google_oidc_fields_preserve_subject_and_first_mcp_authentication(
        tmp_path, token_scope, tokeninfo_scope, include_id_token):
    harness = Harness(tmp_path)
    harness.google = _GoogleWithOidcDetails(token_scope, tokeninfo_scope, include_id_token)
    async with harness.connect() as (provider, http):
        client_id, tokens = await harness.link(http)
        assert (await tools(http, tokens["access_token"])).status_code == 200
        identity = await provider.load_access_token(tokens["access_token"])
        assert identity is not None
        assert identity.claims["sub"] == identity.subject == identity.client_id == "synthetic-owner"
        assert identity.client_id != client_id  # Native Google identity remains the user identity.
        assert "openid" in identity.scopes
        assert await provider._extract_upstream_claims({"id_token": "unused"}) is None
        payload = provider.jwt_issuer.verify_token(tokens["access_token"])
        mapping = await provider._jti_mapping_store.get(key=payload["jti"])
        upstream = await provider._upstream_token_store.get(key=mapping.upstream_token_id)
        assert ("id_token" in upstream.raw_token_data) is include_id_token
        assert not upstream.upstream_claims


async def test_missing_openid_only_in_token_response_causes_scope_403_instead_of_invalid_token_401(tmp_path):
    harness = Harness(tmp_path)
    harness.google = _GoogleWithOidcDetails("https://www.googleapis.com/auth/userinfo.email", "openid")
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http)
        response = await tools(http, tokens["access_token"])
        assert response.status_code == 403
        assert response.json()["error"] == "insufficient_scope"


async def test_persistent_second_tokeninfo_failure_is_mcp_503_and_same_token_recovers(tmp_path):
    harness = Harness(tmp_path)
    harness.google = _GoogleWithOidcDetails()
    harness.google.fail_tokeninfo_after = 1
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http)  # /token returns 200 after the first successful tokeninfo.
        response = await tools(http, tokens["access_token"])
        assert harness.google.tokeninfo_statuses == [200, 503, 503]
        assert response.status_code == 503 and response.json()["error"] == "temporarily_unavailable"
        assert "www-authenticate" not in response.headers
        harness.google.fail_tokeninfo_after = None
        # The same access credential and persisted state work after the outage.
        assert (await tools(http, tokens["access_token"])).status_code == 200


async def test_code_exchange_outage_does_not_consume_code_and_refresh_outage_preserves_handle(tmp_path):
    harness = Harness(tmp_path)
    harness.google = _GoogleWithOidcDetails()
    async with harness.connect() as (provider, http):
        client_id, data = await harness.begin_link(http)
        harness.google.fail_tokeninfo_after = 0
        response = await http.post("/token", data=data)
        assert response.status_code == 503 and "www-authenticate" not in response.headers
        assert await provider._code_store.get(key=data["code"]) is not None
        harness.google.fail_tokeninfo_after = None
        linked = await http.post("/token", data=data)
        assert linked.status_code == 200
        tokens = linked.json()
        post_count = harness.google.calls.count(("POST", "/token"))
        harness.google.fail_tokeninfo_after = len(harness.google.tokeninfo_statuses)
        unavailable = await refresh(http, client_id, tokens["refresh_token"])
        assert unavailable.status_code == 503 and "www-authenticate" not in unavailable.headers
        # Exactly one upstream refresh POST; only tokeninfo GET was retried.
        assert harness.google.calls.count(("POST", "/token")) == post_count + 1
        registered = await provider.get_client(client_id)
        assert await provider.load_refresh_token(registered, tokens["refresh_token"]) is not None
        harness.google.fail_tokeninfo_after = None
        recovered = await refresh(http, client_id, tokens["refresh_token"])
        assert recovered.status_code == 200
        assert recovered.json()["refresh_token"] == tokens["refresh_token"]
        assert (await tools(http, recovered.json()["access_token"])).status_code == 200


@pytest.mark.parametrize("attempt_limit", [2, 3])
async def test_mcp_connect_error_recovers_within_budget_and_persistent_failure_is_503(tmp_path, caplog, attempt_limit):
    class GoogleWithConnectErrors(_GoogleWithOidcDetails):
        failures = 0

        async def respond(self, request):
            if request.url.path == "/tokeninfo" and self.failures:
                self.failures -= 1
                raise httpx2.ConnectError("PRIVATE_CONNECT_ERROR_CANARY", request=request)
            return await super().respond(request)

    harness = Harness(tmp_path, tokeninfo_attempts=attempt_limit)
    harness.google = GoogleWithConnectErrors()
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http)
        harness.google.failures = attempt_limit - 1
        assert (await tools(http, tokens["access_token"])).status_code == 200
        assert harness.google.failures == 0
        harness.google.failures = attempt_limit
        response = await tools(http, tokens["access_token"])
        assert response.status_code == 503
        assert "www-authenticate" not in response.headers
        assert harness.google.failures == 0
        assert (await tools(http, tokens["access_token"])).status_code == 200
    assert "PRIVATE_CONNECT_ERROR_CANARY" not in caplog.text


async def test_native_upstream_expiry_still_rejects_mcp_bearer(tmp_path):
    class ExpiredGoogle(_GoogleWithOidcDetails):
        expired = False

        async def respond(self, request):
            response = await super().respond(request)
            if self.expired and request.url.path == "/tokeninfo" and response.status_code == 200:
                return httpx2.Response(200, json={**response.json(), "expires_in": "-5"})
            return response

    harness = Harness(tmp_path)
    harness.google = ExpiredGoogle()
    async with harness.connect() as (_, http):
        _, tokens = await harness.link(http)
        harness.google.expired = True
        response = await tools(http, tokens["access_token"])
        assert response.status_code == 401 and response.json()["error"] == "invalid_token"
