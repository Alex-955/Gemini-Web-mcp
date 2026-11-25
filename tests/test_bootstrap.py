import hashlib
import json
from pathlib import Path
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import httpx2
import jwt
import pytest

from gemini_local_mcp import bootstrap
from gemini_local_mcp import capture
from gemini_local_mcp.config import parse_settings
from gemini_local_mcp.server import MAX_OWNERS, google_provider


ORIGIN = "https://mcp.example.invalid"
CALLBACK = "https://oauth-redirect.googleusercontent.com/r/synthetic-gemini"
NEW_CALLBACK = "https://oauth-redirect-sandbox.googleusercontent.com/a/synthetic-second"


@pytest.mark.parametrize("value", [
    "https://attacker.invalid/r/x", "https://oauth-redirect.googleusercontent.com.attacker.invalid/r/x",
    "https://oauth-redirect.googleusercontent.com/r/*", "https://oauth-redirect.googleusercontent.com/r/%2a",
    "https://oauth-redirect.googleusercontent.com:443/r/x", "https://oauth-redirect.googleusercontent.com/r/",
    "http://oauth-redirect.googleusercontent.com/r/x", "https://user@oauth-redirect.googleusercontent.com/r/x",
    "https://oauth-redirect.googleusercontent.com/r/x?code=1", "https://oauth-redirect.googleusercontent.com/r/x#x",
    "https://oauth-redirect.googleusercontent.com/r/x?", "https://oauth-redirect.googleusercontent.com/r/x#",
    "https://oauth-redirect.googleusercontent.com/r/[xy]", "https://oauth-redirect.googleusercontent.com/r/x\u00a0y",
    "https://oauth-redirect.googleusercontent.com/r/x\ny",
])
def test_setup_rejects_non_exact_callbacks(value):
    with pytest.raises(ValueError):
        bootstrap.validate_callbacks([value])


def test_all_six_official_google_callback_variants_can_be_proposed():
    callbacks = [f"https://{host}/{prefix}/synthetic-six" for host in bootstrap.OFFICIAL_CALLBACK_HOSTS
                 for prefix in ["r", "a"]]
    assert bootstrap.validate_callbacks(callbacks) == callbacks
    with pytest.raises(ValueError):
        bootstrap.validate_callbacks(callbacks + [CALLBACK])


def test_owner_setup_state_is_required_single_use_and_has_no_other_routes():
    session = bootstrap.SetupSession(ORIGIN, "owner", state="unguessable-operator-state")
    for query in ["code=secret", "state=wrong&code=secret", "state=unguessable-operator-state&code=a&code=b"]:
        assert session.response("GET", "/auth/callback?" + query)[0] == 400
    assert session.code is None
    assert session.response("GET", "/mcp")[0] == 404
    assert session.response("POST", "/register", json.dumps({"redirect_uris": [CALLBACK]}).encode())[0] == 404
    query = urlencode({"state": session.state, "code": "one-use-code"})
    response = session.response("GET", "/auth/callback?" + query)
    assert response[0] == 200 and "one-use-code" not in json.dumps(response)
    assert session.response("GET", "/auth/callback?" + query)[0] == 400


def test_unbounded_wait_is_not_available_for_google_owner_login(monkeypatch, tmp_path):
    _, config, auth_file = setup_files(tmp_path, {"owner_sub": ""})
    monkeypatch.setattr("sys.argv", ["setup", "owner", "--config", str(config),
                                     "--auth-file", str(auth_file), "--timeout", "0"])
    with pytest.raises(SystemExit) as error:
        bootstrap.main()
    assert error.value.code == 2


def identity_fixture(**overrides):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    public["kid"] = "synthetic-key"
    claims = {"iss": "https://accounts.google.com", "aud": "synthetic-client", "sub": "synthetic-owner",
              "iat": int(time.time()), "exp": int(time.time()) + 300, "nonce": "one-time-nonce", **overrides}
    encoded = jwt.encode(claims, key, algorithm="RS256", headers={"kid": "synthetic-key"})
    return encoded, {"keys": [public]}


@pytest.mark.parametrize("override", [
    {"aud": "other-client"}, {"iss": "https://attacker.invalid"}, {"nonce": "other-nonce"},
    {"exp": int(time.time()) - 120}, {"azp": "other-party"}, {"sub": ""},
    {"aud": ["synthetic-client", "other-client"]},
])
def test_owner_binding_verifies_signed_google_identity(override):
    encoded, keys = identity_fixture(**override)
    with pytest.raises((ValueError, jwt.PyJWTError)):
        bootstrap.verify_google_identity(encoded, keys, "synthetic-client", "one-time-nonce")


def test_owner_binding_accepts_signed_identity_only_with_matching_nonce_and_audience():
    encoded, keys = identity_fixture()
    assert bootstrap.verify_google_identity(encoded, keys, "synthetic-client", "one-time-nonce") == "synthetic-owner"
    with pytest.raises(ValueError):
        bootstrap.verify_google_identity(encoded, {"keys": [{**keys["keys"][0], "kid": "other-key"}]}, "synthetic-client", "one-time-nonce")


def test_private_setup_publication_is_private_and_rejects_overwrite_or_links(tmp_path):
    path = tmp_path / "auth.json"
    bootstrap.write_private(path, {"owner_sub": ""})
    assert path.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        bootstrap.write_private(path, {})
    bootstrap.write_private(path, {"owner_sub": "confirmed"}, replace=True)
    link = tmp_path / "link.json"
    link.symlink_to(path)
    with pytest.raises(OSError):
        bootstrap.write_private(link, {}, replace=True)
    assert json.loads(path.read_text()) == {"owner_sub": "confirmed"}
    assert not list(tmp_path.glob(".setup-*"))


def test_real_setup_listener_binds_loopback_and_does_not_log_authorization_codes(capsys):
    session = bootstrap.SetupSession(ORIGIN, "owner", state="operator-state")
    with bootstrap.setup_server(session, 0) as server:
        assert server.server_address[0] == "127.0.0.1"
        task = threading.Thread(target=lambda: [server.handle_request() for _ in range(3)])
        task.start()
        with httpx.Client(base_url=f"http://127.0.0.1:{server.server_port}", trust_env=False) as client:
            assert client.get("/mcp").status_code == 404
            assert client.get("/auth/callback?state=operator-state&code=synthetic-secret", headers={"Host": "attacker.invalid"}).status_code == 400
            response = client.get("/auth/callback?state=operator-state&code=synthetic-secret")
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        task.join(5)
        assert not task.is_alive() and session.code == "synthetic-secret"
    captured = capsys.readouterr()
    assert "synthetic-secret" not in captured.out + captured.err


def setup_files(tmp_path, auth):
    root = tmp_path / "project"
    root.mkdir()
    config = {"host": "127.0.0.1", "port": 18792, "public_url": ORIGIN,
              "workspaces": [{"id": "test", "path": str(root), "access": "read_write", "terminal": False}]}
    control = tmp_path / "control"
    control.mkdir(mode=0o700)
    config_file = control / "config.json"
    config_file.write_text(json.dumps(config))
    auth_file = control / "auth.json"
    bootstrap.write_private(auth_file, auth)
    return parse_settings(config), config_file, auth_file


@pytest.mark.parametrize("mode", ["owner", "add-owner"])
def test_operator_login_binds_only_after_state_pkce_and_signed_identity(monkeypatch, tmp_path, mode):
    auth = {"client_id": "synthetic-client", "client_secret": "synthetic-secret",
            "owner_sub": "" if mode == "owner" else "synthetic-primary",
            "signing_key": "synthetic-signing", "storage_key": "synthetic-storage",
            "allowed_client_redirect_uris": [CALLBACK]}
    settings, _, auth_file = setup_files(tmp_path, auth)
    observed = {}
    selected_subject = "verified-owner"
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = {**jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True), "kid": "fixture"}

    def open_browser(address):
        observed.update({k: v[0] for k, v in parse_qs(urlsplit(address).query).items()})
        assert observed["redirect_uri"] == ORIGIN + "/auth/callback"
        assert observed["scope"] == "openid" and observed["code_challenge_method"] == "S256"
        assert observed["prompt"] == "select_account" and observed["access_type"] == "online"
        return True

    def wait(session, port, timeout, on_start):
        on_start()
        result = session.response("GET", "/auth/callback?" + urlencode({"state": observed["state"], "code": "synthetic-code"}))
        assert result[0] == 200

    def respond(request):
        if request.url.path == "/token":
            body = parse_qs(request.content.decode())
            import base64
            challenge = base64.urlsafe_b64encode(hashlib.sha256(body["code_verifier"][0].encode()).digest()).rstrip(b"=").decode()
            assert challenge == observed["code_challenge"] and body["code"] == ["synthetic-code"]
            claims = {"iss": "https://accounts.google.com", "aud": "synthetic-client", "sub": selected_subject,
                      "iat": int(time.time()), "exp": int(time.time()) + 300, "nonce": observed["nonce"]}
            return httpx2.Response(200, json={
                "id_token": jwt.encode(claims, key, algorithm="RS256", headers={"kid": "fixture"}),
                "access_token": "not-persisted", "refresh_token": "also-not-persisted",
            })
        return httpx2.Response(200, json={"keys": [public]})

    actual_client = httpx2.Client
    monkeypatch.setattr(bootstrap, "wait_for_setup", wait)
    monkeypatch.setattr(bootstrap.httpx2, "Client", lambda **kwargs: actual_client(transport=httpx2.MockTransport(respond), **kwargs))
    if mode == "owner":
        original = auth_file.read_bytes()
        selected_subject = "verified owner"
        with pytest.raises(ValueError, match="owner subjects"):
            bootstrap.bind_owner(settings, auth_file, open_browser=open_browser)
        assert auth_file.read_bytes() == original
        assert auth_file.stat().st_mode & 0o777 == 0o600
        selected_subject = "verified-owner"
        bootstrap.bind_owner(settings, auth_file, open_browser=open_browser)
        expected = {**auth, "owner_sub": "verified-owner"}
    else:
        bootstrap.add_owner(settings, auth_file, open_browser=open_browser)
        expected = {**auth, "extra_owner_subs": ["verified-owner"]}
    assert json.loads(auth_file.read_text()) == expected
    assert auth_file.stat().st_mode & 0o777 == 0o600
    with pytest.raises(ValueError):
        bootstrap.bind_owner(settings, auth_file, open_browser=open_browser)


@pytest.mark.parametrize("overflow", [0, 1])
def test_add_owner_enforces_the_reader_limit_on_final_utf8_bytes(monkeypatch, tmp_path, overflow):
    auth = {"client_id": "synthetic-client", "client_secret": "synthetic-secret",
            "owner_sub": "synthetic-primary", "signing_key": "x" * 48,
            "storage_key": Fernet.generate_key().decode(), "allowed_client_redirect_uris": [CALLBACK]}
    new_subject = "synthetic-β"
    added = {"extra_owner_subs": [new_subject]}
    reader_limit = 32 * 1024
    candidate = json.dumps({**auth, **added}, indent=2, ensure_ascii=False) + "\n"
    auth["signing_key"] += "x" * (reader_limit + overflow - len(candidate.encode("utf-8")))
    settings, _, auth_file = setup_files(tmp_path, auth)
    state = tmp_path / "oauth-state"
    state.mkdir(mode=0o700)
    original = auth_file.read_bytes()
    _, initial_owners = google_provider(settings, auth_file, state)
    assert initial_owners == {"synthetic-primary"}
    monkeypatch.setattr(bootstrap, "_verified_operator_subject", lambda *_args, **_kwargs: new_subject)

    if overflow:
        with pytest.raises(ValueError, match="at most 32 KiB"):
            bootstrap.add_owner(settings, auth_file)
        assert auth_file.read_bytes() == original
        expected_owners = initial_owners
    else:
        bootstrap.add_owner(settings, auth_file)
        assert auth_file.stat().st_size == reader_limit
        assert json.loads(auth_file.read_text()) == {**auth, **added}
        expected_owners = initial_owners | {new_subject}

    assert auth_file.stat().st_mode & 0o777 == 0o600
    assert not list(tmp_path.glob(".setup-*"))
    _, owners = google_provider(settings, auth_file, state)
    assert owners == expected_owners


@pytest.mark.parametrize(("auth", "timeout", "error"), [
    ({}, 300, "primary owner"),
    ({"owner_sub": ""}, 300, "primary owner"),
    ({"owner_sub": "primary", "extra_owner_subs": [f"extra-{i}" for i in range(MAX_OWNERS - 1)]}, 300, "full"),
    ({"owner_sub": "primary"}, 0, "timeout"),
])
def test_add_owner_checks_preconditions_before_opening_google(tmp_path, auth, timeout, error):
    settings, _, auth_file = setup_files(tmp_path, auth)
    original = auth_file.read_bytes()
    with pytest.raises(ValueError, match=error):
        bootstrap.add_owner(settings, auth_file, timeout=timeout,
                            open_browser=lambda _: pytest.fail("no sign-in should start"))
    assert auth_file.read_bytes() == original


@pytest.mark.parametrize("subject", ["synthetic-primary", "synthetic-existing"])
def test_add_owner_rejects_an_already_allowed_identity(monkeypatch, tmp_path, subject):
    auth = {"owner_sub": "synthetic-primary", "extra_owner_subs": ["synthetic-existing"]}
    settings, _, auth_file = setup_files(tmp_path, auth)
    original = auth_file.read_bytes()
    monkeypatch.setattr(bootstrap, "_verified_operator_subject", lambda *_args, **_kwargs: subject)
    with pytest.raises(ValueError, match="already on the allowlist"):
        bootstrap.add_owner(settings, auth_file)
    assert auth_file.read_bytes() == original


def test_add_owner_refuses_to_overwrite_settings_changed_during_login(monkeypatch, tmp_path):
    auth = {"owner_sub": "synthetic-primary", "allowed_client_redirect_uris": [CALLBACK]}
    settings, _, auth_file = setup_files(tmp_path, auth)
    changed = {**auth, "allowed_client_redirect_uris": [CALLBACK, CALLBACK + "-other"]}

    def login(*_args, **_kwargs):
        with pytest.raises(BlockingIOError):
            with bootstrap.setup_lock(auth_file):
                pytest.fail("another setup command must not acquire the lock during sign-in")
        bootstrap.write_private(auth_file, changed, replace=True)
        return "synthetic-new"

    monkeypatch.setattr(bootstrap, "_verified_operator_subject", login)
    with pytest.raises(ValueError, match="changed during sign-in"):
        bootstrap.add_owner(settings, auth_file)
    assert json.loads(auth_file.read_text()) == changed


def test_add_owner_cli_keeps_existing_extra_entries(monkeypatch, tmp_path, capsys):
    auth = {"owner_sub": "synthetic-primary", "extra_owner_subs": ["synthetic-existing"]}
    _, config, auth_file = setup_files(tmp_path, auth)
    monkeypatch.setattr(bootstrap, "_verified_operator_subject", lambda *_args, **_kwargs: "synthetic-second")
    monkeypatch.setattr("sys.argv", ["setup", "add-owner", "--config", str(config), "--auth-file", str(auth_file)])
    bootstrap.main()
    assert json.loads(auth_file.read_text()) == {**auth, "extra_owner_subs": ["synthetic-existing", "synthetic-second"]}
    assert "synthetic-" not in capsys.readouterr().out


def test_cli_add_owner_rejects_unbounded_wait(monkeypatch, tmp_path):
    _, config, auth_file = setup_files(tmp_path, {"owner_sub": "synthetic-primary"})
    monkeypatch.setattr("sys.argv", ["setup", "add-owner", "--config", str(config),
                                     "--auth-file", str(auth_file), "--timeout", "0"])
    monkeypatch.setattr(bootstrap, "add_owner", lambda *_args, **_kwargs: pytest.fail("enrollment started"))
    with pytest.raises(SystemExit) as error:
        bootstrap.main()
    assert error.value.code == 2


@pytest.mark.parametrize(("fields", "count"), [
    ({"owner_sub": ""}, 0),
    ({"owner_sub": "synthetic-primary"}, 1),
    ({"owner_sub": "synthetic-primary", "extra_owner_subs": ["synthetic-extra"]}, 2),
])
def test_setup_status_exposes_only_owner_count_and_binding_flag(monkeypatch, tmp_path, capsys, fields, count):
    auth = {**fields, "client_secret": "synthetic-secret", "allowed_client_redirect_uris": [CALLBACK]}
    _, config, auth_file = setup_files(tmp_path, auth)
    monkeypatch.setattr("sys.argv", ["setup", "status", "--config", str(config), "--auth-file", str(auth_file)])
    bootstrap.main()
    output = capsys.readouterr().out
    status = json.loads(output)
    assert status["owner_count"] == count and status["owner_bound"] is (count > 0)
    assert status["callback_confirmed"] is True and status["callback_count"] == 1 and status["public_url"] == ORIGIN
    assert "synthetic-" not in output and "owner_sub" not in output
    assert CALLBACK not in output


def setup_mode(monkeypatch, config, auth_file, mode, *args):
    monkeypatch.setattr("sys.argv", ["setup", mode, "--config", str(config), "--auth-file", str(auth_file), *args])
    bootstrap.main()


def callback_list(count):
    return [f"{CALLBACK}-{number}" for number in range(count)]


def test_capture_additional_waits_for_a_new_private_proposal_without_changing_auth(monkeypatch, tmp_path, capsys):
    auth = {"owner_sub": "synthetic-primary", "allowed_client_redirect_uris": callback_list(6)}
    settings, config, auth_file = setup_files(tmp_path, auth)
    original = auth_file.read_bytes()
    diagnostic = auth_file.parent / "registration-diagnostic.json"
    bootstrap.write_private(diagnostic, {"previous": True})
    pending = auth_file.parent / "pending-redirects.json"

    def fake_capture(loaded, path, timeout):
        assert (loaded, path, timeout) == (settings, pending, 0)
        with pytest.raises(BlockingIOError):
            with bootstrap.setup_lock(auth_file):
                pytest.fail("capture must hold the setup lock")
        bootstrap.write_private(path, {"redirect_uris": [NEW_CALLBACK]})

    monkeypatch.setattr(capture, "capture_once", fake_capture)
    setup_mode(monkeypatch, config, auth_file, "capture-additional", "--timeout", "0")
    output = capsys.readouterr().out
    assert json.loads(output) == {"candidate_file": str(pending), "sha256": hashlib.sha256(pending.read_bytes()).hexdigest(),
                                  "callback_requires_local_confirmation": True}
    assert NEW_CALLBACK not in output and auth_file.read_bytes() == original
    assert json.loads(diagnostic.read_text()) == {"previous": True}


@pytest.mark.parametrize(("callbacks", "pending", "timeout", "exit_code"), [
    ([], False, 0, None),
    ([CALLBACK, CALLBACK], False, 0, None),
    (callback_list(12), False, 0, None),
    (callback_list(6), True, 0, None),
    (callback_list(6), False, 1, 2),
    (callback_list(6), False, 601, 2),
])
def test_capture_additional_refuses_unsafe_preconditions(monkeypatch, tmp_path, callbacks, pending, timeout, exit_code):
    _, config, auth_file = setup_files(tmp_path, {"owner_sub": "synthetic-primary", "allowed_client_redirect_uris": callbacks})
    candidate = auth_file.parent / "pending-redirects.json"
    if pending:
        bootstrap.write_private(candidate, {"redirect_uris": [NEW_CALLBACK]})
    monkeypatch.setattr(capture, "capture_once", lambda *_: pytest.fail("unexpected capture listener"))
    with pytest.raises(SystemExit) as error:
        setup_mode(monkeypatch, config, auth_file, "capture-additional", "--timeout", str(timeout))
    if exit_code is not None:
        assert error.value.code == exit_code
    assert candidate.exists() is pending


@pytest.mark.parametrize("mode", ["capture", "confirm-redirects"])
def test_initial_callback_commands_still_refuse_to_replace_configured_callbacks(monkeypatch, tmp_path, mode):
    _, config, auth_file = setup_files(tmp_path, {"owner_sub": "synthetic-primary", "allowed_client_redirect_uris": [CALLBACK]})
    original = auth_file.read_bytes()
    candidate = auth_file.parent / "pending-redirects.json"
    args = []
    if mode == "confirm-redirects":
        bootstrap.write_private(candidate, {"redirect_uris": [NEW_CALLBACK]})
        args = ["--sha256", hashlib.sha256(candidate.read_bytes()).hexdigest()]
    monkeypatch.setattr(capture, "capture_once", lambda *_: pytest.fail("unexpected capture listener"))
    with pytest.raises(SystemExit):
        setup_mode(monkeypatch, config, auth_file, mode, *args)
    assert auth_file.read_bytes() == original
    assert candidate.exists() is (mode == "confirm-redirects")


def test_add_redirects_cli_appends_only_new_exact_callbacks_and_counts_them(monkeypatch, tmp_path, capsys):
    old = callback_list(6)
    auth = {"owner_sub": "synthetic-primary", "extra_owner_subs": ["synthetic-other"],
            "client_secret": "synthetic-secret", "allowed_client_redirect_uris": old}
    _, config, auth_file = setup_files(tmp_path, auth)
    candidate = auth_file.parent / "pending-redirects.json"
    bootstrap.write_private(candidate, {"redirect_uris": [old[0], NEW_CALLBACK]})
    setup_mode(monkeypatch, config, auth_file, "add-redirects", "--sha256", hashlib.sha256(candidate.read_bytes()).hexdigest())
    assert json.loads(capsys.readouterr().out) == {"callbacks_added": 1}
    assert json.loads(auth_file.read_text()) == {**auth, "allowed_client_redirect_uris": [*old, NEW_CALLBACK]}
    assert auth_file.stat().st_mode & 0o777 == 0o600
    assert not candidate.exists()
    setup_mode(monkeypatch, config, auth_file, "status")
    output = capsys.readouterr().out
    d = json.loads(output)
    assert d["owner_count"] == 2 and d["callback_count"] == 7 and d["callback_confirmed"] is True
    assert "synthetic-" not in output and "googleusercontent.com" not in output


@pytest.mark.parametrize(("existing", "proposed", "change_bytes", "error"), [
    ([CALLBACK], [NEW_CALLBACK], True, "matching --sha256"),
    ([CALLBACK], [CALLBACK], False, "no new callbacks"),
    ([CALLBACK], [CALLBACK + "*"], False, "exact official"),
    ([CALLBACK], ["https://www.google.com/a/disallowed"], False, "exact official"),
    ([], [NEW_CALLBACK], False, "exact Gemini callback URLs"),
    (callback_list(12), [NEW_CALLBACK], False, "one to 12"),
])
def test_add_redirects_failures_keep_both_private_files(tmp_path, existing, proposed, change_bytes, error):
    _, _, auth_file = setup_files(tmp_path, {"owner_sub": "synthetic-primary", "allowed_client_redirect_uris": existing})
    candidate = auth_file.parent / "pending-redirects.json"
    bootstrap.write_private(candidate, {"redirect_uris": proposed})
    digest = hashlib.sha256(candidate.read_bytes()).hexdigest()
    if change_bytes:
        candidate.write_bytes(candidate.read_bytes() + b" ")
    old_auth, old_candidate = auth_file.read_bytes(), candidate.read_bytes()
    with pytest.raises(ValueError, match=error):
        bootstrap.add_redirects(auth_file, candidate, digest)
    assert auth_file.read_bytes() == old_auth and candidate.read_bytes() == old_candidate
    assert auth_file.stat().st_mode & 0o777 == 0o600


def test_add_redirects_preserves_original_when_updated_file_is_too_large(tmp_path):
    auth = {"owner_sub": "synthetic-primary", "signing_key": "x" * 48, "allowed_client_redirect_uris": [CALLBACK]}
    updated = {**auth, "allowed_client_redirect_uris": [CALLBACK, NEW_CALLBACK]}
    size = len((json.dumps(updated, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    auth["signing_key"] += "x" * (32 * 1024 + 1 - size)
    _, _, auth_file = setup_files(tmp_path, auth)
    original = auth_file.read_bytes()
    candidate = auth_file.parent / "pending-redirects.json"
    bootstrap.write_private(candidate, {"redirect_uris": [NEW_CALLBACK]})
    with pytest.raises(ValueError, match="at most 32 KiB"):
        bootstrap.add_redirects(auth_file, candidate, hashlib.sha256(candidate.read_bytes()).hexdigest())
    assert auth_file.read_bytes() == original and candidate.exists()
