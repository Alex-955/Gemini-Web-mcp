import json
from pathlib import Path
import secrets

from cryptography.fernet import Fernet
import httpx2
import pytest
from starlette.testclient import TestClient

from fastmcp.server.auth import AccessToken, AuthContext
from fastmcp.server.auth.providers.google import GoogleTokenVerifier
from fastmcp.server.auth.providers.jwt import JWTVerifier, RSAKeyPair

from gemini_local_mcp.config import parse_settings, require_external_control_plane
from gemini_local_mcp.server import (
    MAX_OWNERS, create_mcp, exclusive_state, google_provider, owner_check, parse_owner_subs, secure_json,
)


def settings_for(root):
    return parse_settings({"host": "127.0.0.1", "port": 18792, "public_url": "https://mcp.example.invalid",
                           "workspaces": [{"id": "test", "path": str(root), "access": "read_write", "terminal": True}]})


def private_auth(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    state = tmp_path / "private-state"
    state.mkdir(mode=0o700)
    path = state / "auth.json"
    path.write_text(json.dumps({
        "client_id": "synthetic.apps.googleusercontent.com", "client_secret": secrets.token_urlsafe(32),
        "owner_sub": "synthetic-owner", "signing_key": secrets.token_urlsafe(48),
        "storage_key": Fernet.generate_key().decode(),
        "allowed_client_redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/synthetic-client"]
    }))
    path.chmod(0o600)
    return settings_for(project), path, state


def test_no_owner_autoenrollment_or_empty_owner():
    with pytest.raises(ValueError):
        owner_check("")
    check = owner_check("owner")
    assert not check(AuthContext(token=None, component=None))
    for subject, expected in [("owner", True), ("stranger", False)]:
        token = AccessToken(token="synthetic", client_id="fixture", scopes=[], claims={"sub": subject})
        assert check(AuthContext(token=token, component=None)) is expected


def test_owner_allowlist_preserves_legacy_and_matches_literal_subjects():
    assert parse_owner_subs({"owner_sub": "owner-a"}) == frozenset({"owner-a"})
    assert parse_owner_subs({"owner_sub": "a" * 255, "extra_owner_subs": ["b", "c", "d", "e"]}) == {
        "a" * 255, "b", "c", "d", "e",
    }
    check = owner_check(parse_owner_subs({"owner_sub": "owner-a", "extra_owner_subs": ["owner-β"]}))
    for subject, expected in [("owner-a", True), ("owner-β", True), ("Owner-a", False),
                              ("stranger", False), ("owner-a ", False), (None, False), (42, False)]:
        token = AccessToken(token="synthetic", client_id="fixture", scopes=[], claims={"sub": subject})
        assert check(AuthContext(token=token, component=None)) is expected


@pytest.mark.parametrize("auth", [
    {},
    {"owner_sub": ""},
    {"owner_sub": 1},
    {"owner_sub": "owner-a", "unknown_field": True},
    {"owner_sub": "owner a"},
    {"owner_sub": "owner-a\t"},
    {"owner_sub": "owner\u00a0a"},
    {"owner_sub": "owner\x00a"},
    {"owner_sub": "owner\x7fa"},
    {"owner_sub": "owner\u0085a"},
    {"owner_sub": "owner\u200ba"},
    {"owner_sub": "owner\ud800a"},
    {"owner_sub": "a" * 256},
    {"owner_sub": "*"},
    {"owner_sub": "owner-?"},
    {"owner_sub": "[ab]"},
    {"owner_sub": "owner-a", "extra_owner_subs": None},
    {"owner_sub": "owner-a", "extra_owner_subs": "owner-b"},
    {"owner_sub": "owner-a", "extra_owner_subs": [""]},
    {"owner_sub": "owner-a", "extra_owner_subs": ["b\n"]},
    {"owner_sub": "owner-a", "extra_owner_subs": ["b\x1b"]},
    {"owner_sub": "owner-a", "extra_owner_subs": ["*"]},
    {"owner_sub": "owner-a", "extra_owner_subs": [1]},
    {"owner_sub": "owner-a", "extra_owner_subs": ["owner-b", "owner-b"]},
    {"owner_sub": "owner-a", "extra_owner_subs": ["owner-a"]},
    {"owner_sub": "owner-a", "extra_owner_subs": [f"owner-{i}" for i in range(MAX_OWNERS)]},
])
def test_owner_allowlist_rejects_invalid_auth_fields(auth):
    with pytest.raises(ValueError):
        parse_owner_subs(auth)


@pytest.mark.parametrize("owners", [[], frozenset(), [" "], ["owner\x00"], ["owner", 2], [None], 2])
def test_owner_check_rejects_invalid_collections(owners):
    with pytest.raises(ValueError):
        owner_check(owners)


def test_auth_file_permissions_and_symlinks(tmp_path):
    path = tmp_path / "auth.json"
    path.write_text("{}")
    path.chmod(0o644)
    with pytest.raises(ValueError):
        secure_json(path)
    path.chmod(0o600)
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(OSError):
        secure_json(link)
    assert secure_json(path) == {}


def test_only_one_server_process_can_own_auth_state(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    with exclusive_state(state):
        with pytest.raises(BlockingIOError):
            with exclusive_state(state):
                pytest.fail("a second state owner must be refused")
    with exclusive_state(state):
        pass  # A stopped process releases the state for the next launch.


def test_control_plane_cannot_be_inside_any_grant(tmp_path):
    settings = settings_for(tmp_path)
    with pytest.raises(ValueError):
        require_external_control_plane(settings, tmp_path / "tokens.json")


def test_google_discovery_registration_and_pkce_are_local(tmp_path):
    settings, authfile, state = private_auth(tmp_path)
    provider, owner = google_provider(settings, authfile, state)
    assert owner == frozenset({"synthetic-owner"})
    assert provider._fastmcp_access_token_expiry_seconds == 3600
    app = create_mcp(settings, provider, owner).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=settings.public_url) as client:
        metadata = client.get("/.well-known/oauth-authorization-server")
        assert metadata.status_code == 200
        doc = metadata.json()
        assert doc["issuer"].rstrip("/") == settings.public_url
        assert "code" in doc["response_types_supported"]
        assert doc["code_challenge_methods_supported"] == ["S256"]
        assert doc["registration_endpoint"].endswith("/register")
        protected = client.get("/.well-known/oauth-protected-resource/mcp")
        assert protected.status_code == 200
        assert protected.json()["resource"] == settings.public_url + "/mcp"
        for uri, status in [("https://oauth-redirect.googleusercontent.com/r/synthetic-client", 201), ("https://attacker.invalid/callback", 400)]:
            registered = client.post("/register", json={"redirect_uris": [uri], "grant_types": ["authorization_code", "refresh_token"],
                                                        "response_types": ["code"], "token_endpoint_auth_method": "none"})
            assert registered.status_code == status
            if status == 201:
                client_id = registered.json()["client_id"]
        bad_pkce = client.get("/authorize", params={"client_id": client_id, "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/synthetic-client",
                                                    "response_type": "code", "scope": "openid", "state": "synthetic",
                                                    "code_challenge": "a" * 43, "code_challenge_method": "plain",
                                                    "resource": settings.public_url + "/mcp"}, follow_redirects=False)
        assert bad_pkce.status_code in {400, 302, 303}
        assert "unsupported" in bad_pkce.text.lower() or "error=" in bad_pkce.headers.get("location", "")


def test_google_provider_rejects_unknown_auth_key(tmp_path):
    settings, authfile, state = private_auth(tmp_path)
    auth = json.loads(authfile.read_text())
    authfile.write_text(json.dumps({**auth, "unexpected_key": True}))
    with pytest.raises(ValueError, match="unexpected private OAuth settings"):
        google_provider(settings, authfile, state)


def test_google_provider_accepts_both_batches_but_no_unlisted_callback(tmp_path):
    settings, authfile, state = private_auth(tmp_path)
    auth = json.loads(authfile.read_text())
    callbacks = [f"https://oauth-redirect.googleusercontent.com/r/synthetic-{i}" for i in range(12)]
    authfile.write_text(json.dumps({**auth, "allowed_client_redirect_uris": callbacks}))
    provider, owners = google_provider(settings, authfile, state)
    app = create_mcp(settings, provider, owners).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=settings.public_url) as client:
        for callback, expected in [
            (callbacks[0], 201), (callbacks[-1], 201), (callbacks[-1] + "-unlisted", 400),
            (callbacks[-1] + "?hint=synthetic", 400), (callbacks[-1] + "#synthetic", 400),
            (callbacks[-1].replace(".com/", ".com:443/"), 400),
        ]:
            response = client.post("/register", json={"redirect_uris": [callback],
                                   "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                                   "token_endpoint_auth_method": "none"})
            assert response.status_code == expected
            if expected == 400:
                assert response.json()["error"] == "invalid_redirect_uri"
                assert callback not in response.text


@pytest.mark.parametrize("method", ["GET", "POST", "HEAD"])
def test_authorize_requires_full_exact_callback_issued_to_the_existing_client(tmp_path, method):
    settings, authfile, state = private_auth(tmp_path)
    first = "https://oauth-redirect.googleusercontent.com/r/synthetic-existing"
    second = "https://oauth-redirect.googleusercontent.com/a/synthetic-other"
    auth = json.loads(authfile.read_text())
    authfile.write_text(json.dumps({**auth, "allowed_client_redirect_uris": [first, second]}))
    provider, owners = google_provider(settings, authfile, state)
    app = create_mcp(settings, provider, owners).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=settings.public_url) as client:
        reg = client.post("/register", json={"redirect_uris": [first], "response_types": ["code"],
                           "grant_types": ["authorization_code", "refresh_token"], "token_endpoint_auth_method": "none"})
        assert reg.status_code == 201
        client_id = reg.json()["client_id"]
    # Use the persisted client record after a fresh provider/app construction.
    provider, owners = google_provider(settings, authfile, state)
    app = create_mcp(settings, provider, owners).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=settings.public_url) as client:
        params = {"client_id": client_id, "response_type": "code", "scope": "openid", "state": "synthetic",
                  "code_challenge": "a" * 43, "code_challenge_method": "S256", "resource": settings.public_url + "/mcp"}

        def authorize(redirects):
            from urllib.parse import urlencode

            fields = [*params.items(), *(("redirect_uri", uri) for uri in redirects)]
            if method == "GET":
                return client.get("/authorize", params=fields, follow_redirects=False)
            return client.request(method, "/authorize", content=urlencode(fields),
                                  headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)

        for invalid in [[second], [first + "?hint=synthetic"], [first + "#synthetic"],
                        [first.replace(".com/", ".com:443/")], [first, first], [""]]:
            denied = authorize(invalid)
            assert denied.status_code == 400 and "location" not in denied.headers
        for valid in [[first], []]:
            accepted = authorize(valid)
            assert accepted.status_code == 302
            assert accepted.headers["location"].split("?", 1)[0].endswith("/consent")


@pytest.mark.parametrize("duplicate", [True, False])
def test_google_provider_rejects_duplicate_or_overfull_callbacks(tmp_path, duplicate):
    settings, authfile, state = private_auth(tmp_path)
    auth = json.loads(authfile.read_text())
    base = "https://oauth-redirect.googleusercontent.com/r/synthetic"
    callbacks = [base, base] if duplicate else [f"{base}-{i}" for i in range(13)]
    authfile.write_text(json.dumps({**auth, "allowed_client_redirect_uris": callbacks}))
    with pytest.raises(ValueError):
        google_provider(settings, authfile, state)


def test_both_configured_owners_can_call_http_tools_but_a_stranger_cannot(tmp_path):
    settings, authfile, state = private_auth(tmp_path)
    auth = json.loads(authfile.read_text())
    authfile.write_text(json.dumps({**auth, "extra_owner_subs": ["synthetic-other-owner"]}))
    _, allowed = google_provider(settings, authfile, state)
    assert allowed == frozenset({"synthetic-owner", "synthetic-other-owner"})

    key = RSAKeyPair.generate()
    verifier = JWTVerifier(public_key=key.public_key, issuer=settings.public_url, audience="synthetic-mcp",
                           algorithm="RS256", required_scopes=["workspace"])
    app = create_mcp(settings, verifier, allowed).http_app(path="/mcp", json_response=True, stateless_http=True)
    with TestClient(app, base_url=settings.public_url) as client:
        for subject in ("synthetic-owner", "synthetic-other-owner", "stranger"):
            token = key.create_token(subject=subject, issuer=settings.public_url, audience="synthetic-mcp",
                                     scopes=["workspace"], expires_in_seconds=120)
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
            listed = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            called = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                 "params": {"name": "list_workspaces", "arguments": {}}})
            assert listed.status_code == 200 and called.status_code == 200
            result = called.json()
            tools = listed.json()["result"]["tools"]
            if subject == "stranger":
                assert not tools
                assert result.get("error") or result.get("result", {}).get("isError")
            else:
                assert len(tools) == 15
                assert not result["result"].get("isError")
                assert result["result"]["structuredContent"]["workspaces"] == [
                    {"id": "test", "access": "read_write", "terminal": True},
                ]


def test_wildcard_callback_rejected(tmp_path):
    settings, authfile, state = private_auth(tmp_path)
    auth = json.loads(authfile.read_text())
    auth["allowed_client_redirect_uris"] = ["https://oauth-redirect.googleusercontent.com/r/*"]
    authfile.write_text(json.dumps(auth))
    with pytest.raises(ValueError):
        google_provider(settings, authfile, state)


async def test_google_verifier_preserves_owner_subject_and_rejects_other_audience():
    requests = []

    def respond(request):
        requests.append(request)
        token = request.headers.get("authorization", "")
        if request.url.path.endswith("tokeninfo"):
            return httpx2.Response(200, json={"aud": "expected-client" if token.endswith("valid") else "wrong-client",
                                              "sub": "synthetic-owner", "scope": "openid", "expires_in": "300"})
        return httpx2.Response(200, json={})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as client:
        verifier = GoogleTokenVerifier(required_scopes=["openid"], audience="expected-client", http_client=client)
        result = await verifier.verify_token("valid")
        assert result.claims["sub"] == "synthetic-owner"
        assert await verifier.verify_token("other") is None
        assert requests and all("token" not in r.url.query.decode() for r in requests)
