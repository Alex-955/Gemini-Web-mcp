"""Operator-only remote setup. This listener never exposes workspace tools."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
from urllib.parse import parse_qs, urlencode, urlsplit
import webbrowser

import httpx2
import jwt

from .config import load_settings, require_external_control_plane
from .server import (
    MAX_ALLOWED_CALLBACKS, MAX_OWNERS, MAX_PRIVATE_JSON_BYTES,
    OFFICIAL_CALLBACK_HOSTS as OFFICIAL_CALLBACK_HOSTS,
    parse_owner_subs, secure_json, validate_callbacks,
)


def write_private(path: Path, value: dict, *, replace: bool = False) -> None:
    """Publish a private file; replacement requires an existing safe private file."""
    if replace:
        secure_json(path)
    elif os.path.lexists(path):
        raise FileExistsError("refusing to replace an existing setup file")
    encoded = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_PRIVATE_JSON_BYTES:
        raise ValueError("private setup JSON must be at most 32 KiB")
    fd, temporary = tempfile.mkstemp(prefix=".setup-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as target:
            os.fchmod(target.fileno(), 0o600)
            target.write(encoded)
            target.flush()
            os.fsync(target.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path, follow_symlinks=False)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def setup_lock(auth_file: Path):
    fd = os.open(auth_file.parent / ".setup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_google_identity(encoded: str, jwks: dict, client_id: str, nonce: str) -> str:
    header = jwt.get_unverified_header(encoded)
    if header.get("alg") != "RS256":
        raise ValueError("unexpected Google identity signature algorithm")
    keys = jwt.PyJWKSet.from_dict(jwks).keys
    key = next((item.key for item in keys if item.key_id == header.get("kid")), None)
    if key is None:
        raise ValueError("Google identity signing key was not found")
    claims = jwt.decode(encoded, key, algorithms=["RS256"], audience=client_id,
                        issuer=["https://accounts.google.com", "accounts.google.com"], leeway=30,
                        options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"]})
    if not isinstance(claims["nonce"], str) or not hmac.compare_digest(claims["nonce"], nonce):
        raise ValueError("Google identity nonce did not match")
    if claims.get("azp", client_id) != client_id:
        raise ValueError("Google identity authorized party did not match")
    if isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and "azp" not in claims:
        raise ValueError("Google identity with multiple audiences needs an authorized party")
    subject = claims["sub"]
    if not isinstance(subject, str) or not subject or len(subject) > 255:
        raise ValueError("Google identity subject is invalid")
    return subject


class SetupSession:
    def __init__(self, origin: str, mode: str, *, state: str = ""):
        if mode != "owner":
            raise ValueError("this listener is only for operator Google login")
        self.origin = origin
        self.mode = mode
        self.state = state
        self.code: str | None = None

    def response(self, method: str, target: str, body: bytes = b"") -> tuple[int, dict, dict]:
        """Operator callback only: no MCP tools, valid tokens, or authorization codes."""
        url = urlsplit(target)
        if method != "GET" or url.path != "/auth/callback":
            return 404, {}, {"error": "setup_only"}
        query = parse_qs(url.query)
        state, code = query.get("state", []), query.get("code", [])
        if (len(state) != 1 or not hmac.compare_digest(state[0], self.state)
                or len(code) != 1 or not code[0] or len(code[0]) > 4096 or self.code):
            return 400, {}, {"error": "invalid_setup_callback"}
        self.code = code[0]
        return 200, {}, {"message": "Google login received. You can return to setup."}


def setup_server(session: SetupSession, port: int) -> HTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass  # Query strings may contain a one-use authorization code.

        def do_GET(self):
            self.handle_setup()

        def do_POST(self):
            self.handle_setup()

        def handle_setup(self):
            try:
                if len(self.path) > 16384 or self.headers.get("Host") not in {
                    urlsplit(session.origin).hostname, "127.0.0.1:" + str(self.server.server_port)
                }:
                    self.send_error(400)
                    return
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 <= size <= 16384 or self.headers.get("Transfer-Encoding"):
                    self.send_error(413)
                    return
                body = self.rfile.read(size)
                status, headers, document = session.response(self.command, self.path, body)
                encoded = json.dumps(document).encode()
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
            except (OSError, ValueError):
                self.close_connection = True

    class BoundedHTTPServer(HTTPServer):
        def get_request(self):
            sock, address = super().get_request()
            sock.settimeout(2)
            return sock, address

    server = BoundedHTTPServer(("127.0.0.1", port), Handler)
    server.timeout = 0.5
    return server


def wait_for_setup(session: SetupSession, port: int, timeout: int, *, on_start=None) -> None:
    deadline = time.monotonic() + timeout
    with setup_server(session, port) as server:
        if on_start:
            on_start()
        while time.monotonic() < deadline and session.code is None:
            server.handle_request()
    if session.code is None:
        raise TimeoutError("setup timed out; no workspace tools were exposed")


def _verified_operator_subject(settings, auth: dict, *, timeout: int, open_browser) -> str:
    state, nonce, verifier = (secrets.token_urlsafe(48) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    redirect = settings.public_url + "/auth/callback"
    session = SetupSession(settings.public_url, "owner", state=state)
    address = "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode({
        "client_id": auth["client_id"], "redirect_uri": redirect, "response_type": "code", "scope": "openid",
        "state": state, "nonce": nonce, "code_challenge": challenge, "code_challenge_method": "S256",
        "prompt": "select_account", "access_type": "online",
    })
    def launch():
        if not open_browser(address):
            raise RuntimeError("could not open Google sign-in; rerun setup in an interactive Mac session")
        print("Google sign-in opened on this Mac; choose the account allowed to access this computer.", flush=True)
    wait_for_setup(session, settings.port, timeout, on_start=launch)
    with httpx2.Client(timeout=15, follow_redirects=False) as client:
        response = client.post("https://oauth2.googleapis.com/token", data={
            "grant_type": "authorization_code", "client_id": auth["client_id"], "client_secret": auth["client_secret"],
            "code": session.code, "redirect_uri": redirect, "code_verifier": verifier,
        })
        if response.status_code != 200:
            raise ValueError("Google refused the setup token exchange; no owner was bound")
        identity = response.json().get("id_token")
        keys = client.get("https://www.googleapis.com/oauth2/v3/certs")
        if not isinstance(identity, str) or keys.status_code != 200:
            raise ValueError("Google identity verification could not complete; no owner was bound")
        return verify_google_identity(identity, keys.json(), auth["client_id"], nonce)


def bind_owner(settings, auth_file: Path, *, timeout: int = 300, open_browser=webbrowser.open) -> None:
    require_external_control_plane(settings, auth_file.parent)
    auth = secure_json(auth_file)
    if auth.get("owner_sub"):
        raise ValueError("owner is already bound; refusing to replace it")
    # This assignment is only reachable from an operator-launched, state-bound
    # login. No workspace server is running and no token is retained from setup.
    subject = _verified_operator_subject(settings, auth, timeout=timeout, open_browser=open_browser)
    updated = {**auth, "owner_sub": subject}
    parse_owner_subs(updated)
    write_private(auth_file, updated, replace=True)


class _OwnerEnrollmentError(ValueError):
    """A fixed, operator-visible enrollment error without OAuth values."""


def add_owner(settings, auth_file: Path, *, timeout: int = 300, open_browser=webbrowser.open) -> None:
    if type(timeout) is not int or not 5 <= timeout <= 600:
        raise _OwnerEnrollmentError("Owner enrollment timeout must be 5-600 seconds.")
    require_external_control_plane(settings, auth_file.parent)
    with setup_lock(auth_file):
        auth = secure_json(auth_file)
        if isinstance(auth, dict) and not auth.get("owner_sub"):
            raise _OwnerEnrollmentError("Bind the primary owner before adding another account.")
        owners = parse_owner_subs(auth)
        if len(owners) >= MAX_OWNERS:
            raise _OwnerEnrollmentError("The owner allowlist is full.")

        subject = _verified_operator_subject(settings, auth, timeout=timeout, open_browser=open_browser)
        if subject in owners:
            raise _OwnerEnrollmentError("The selected Google account is already on the allowlist.")
        if secure_json(auth_file) != auth:
            raise _OwnerEnrollmentError("Private OAuth settings changed during sign-in. Enrollment was cancelled.")

        updated = {**auth, "extra_owner_subs": [*auth.get("extra_owner_subs", []), subject]}
        parse_owner_subs(updated)
        write_private(auth_file, updated, replace=True)


class _RedirectSetupError(ValueError):
    """A fixed operator-facing message for callback setup."""


def add_redirects(auth_file: Path, candidate_file: Path, expected_sha256: str) -> int:
    """Append an operator-confirmed proposal, returning the number of new callbacks."""
    if not isinstance(expected_sha256, str) or not expected_sha256:
        raise _RedirectSetupError("Inspect the proposal locally and supply its SHA-256.")
    with setup_lock(auth_file):
        auth = secure_json(auth_file)
        existing = validate_callbacks(auth.get("allowed_client_redirect_uris"), max_count=MAX_ALLOWED_CALLBACKS)
        candidate = secure_json(candidate_file, expected_sha256=expected_sha256)
        proposed = validate_callbacks(candidate.get("redirect_uris"))
        new_uris = [uri for uri in proposed if uri not in existing]
        if not new_uris:
            raise _RedirectSetupError("The proposal contains no new callbacks.")
        merged = validate_callbacks([*existing, *new_uris], max_count=MAX_ALLOWED_CALLBACKS)
        write_private(auth_file, {**auth, "allowed_client_redirect_uris": merged}, replace=True)
        candidate_file.unlink()
        return len(new_uris)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=[
        "owner", "add-owner", "capture", "capture-additional", "confirm-redirects", "add-redirects", "status",
    ])
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--auth-file", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=300,
                        help="seconds to wait; capture only: 0 waits until a callback proposal arrives")
    parser.add_argument("--sha256")
    args = parser.parse_args()
    os.umask(0o077)
    settings = load_settings(args.config)
    try:
        require_external_control_plane(settings, args.config.parent, args.auth_file.parent)
    except ValueError as exc:
        parser.error(str(exc))
    capturing = args.mode in {"capture", "capture-additional"}
    if not (5 <= args.timeout <= 600 or (capturing and args.timeout == 0)):
        parser.error("timeout must be 5-600 seconds, or 0 for callback capture only")
    candidate_file = args.auth_file.parent / "pending-redirects.json"
    try:
        if args.mode == "add-owner":
            add_owner(settings, args.auth_file, timeout=args.timeout)
            print("Additional owner bound. Setup listener has stopped. No workspace tools were exposed.")
            return
        if args.mode == "add-redirects":
            added = add_redirects(args.auth_file, candidate_file, args.sha256)
            print(json.dumps({"callbacks_added": added}))
            return
        with setup_lock(args.auth_file):
            auth = secure_json(args.auth_file)
            callbacks = auth.get("allowed_client_redirect_uris", [])
            if args.mode == "status":
                unbound = auth.get("owner_sub", "") == "" and auth.get("extra_owner_subs", []) == []
                owner_count = 0 if unbound else len(parse_owner_subs(auth))
                callback_count = len(validate_callbacks(callbacks, max_count=MAX_ALLOWED_CALLBACKS)) if callbacks else 0
                print(json.dumps({"owner_bound": owner_count > 0, "owner_count": owner_count,
                                  "callback_confirmed": callback_count > 0, "callback_count": callback_count,
                                  "pending_callback": candidate_file.exists(), "public_url": settings.public_url,
                                  "workspaces": [{"id": item.id, "path": str(item.path), "terminal": item.terminal} for item in settings.workspaces]}))
            elif args.mode == "owner":
                bind_owner(settings, args.auth_file, timeout=args.timeout)
                print("Owner bound. Setup listener has stopped. No workspace tools were exposed.")
            elif capturing:
                if os.path.lexists(candidate_file) or (args.mode == "capture" and callbacks):
                    raise ValueError("a callback proposal or confirmed callback already exists; refusing to replace it")
                if args.mode == "capture-additional":
                    existing = validate_callbacks(callbacks, max_count=MAX_ALLOWED_CALLBACKS)
                    if len(existing) >= MAX_ALLOWED_CALLBACKS:
                        raise _RedirectSetupError("The callback allowlist is full.")
                del auth
                from .capture import capture_once

                capture_once(settings, candidate_file, args.timeout)
                print(json.dumps({"candidate_file": str(candidate_file), "sha256": hashlib.sha256(candidate_file.read_bytes()).hexdigest(),
                                  "callback_requires_local_confirmation": True}))
            else:
                if not args.sha256:
                    raise ValueError("inspect the exact callback locally and pass the matching --sha256")
                if callbacks:
                    raise ValueError("callbacks are already configured; refusing to replace them")
                candidate = secure_json(candidate_file, expected_sha256=args.sha256)
                auth["allowed_client_redirect_uris"] = validate_callbacks(candidate.get("redirect_uris"))
                write_private(args.auth_file, auth, replace=True)
                candidate_file.unlink()
                print("Exact callback saved. Retry adding the connector after starting the authenticated service.")
    except (_OwnerEnrollmentError, _RedirectSetupError) as error:
        raise SystemExit(str(error)) from None
    except Exception:
        # Third-party OAuth exceptions can contain codes, tokens or URLs.
        raise SystemExit("Setup failed safely. No workspace tools were exposed. Check private configuration and retry.") from None


if __name__ == "__main__":
    main()
