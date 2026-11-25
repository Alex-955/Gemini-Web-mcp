"""Google linking compatibility for the pinned FastMCP 4.2.2, one process only.

Keep FastMCP's authorization, consent, PKCE, Google verification and encrypted
storage. Only the downstream refresh credential is an opaque, stable handle.
Its lifetime lives in storage, so a successful refresh can extend it without
changing the credential Google already holds. No refresh JWT is kept in reserve.

This adapter deliberately uses the pinned version's session stores and transparent
refresh helper; upgrading FastMCP requires reviewing this module and its flow tests.
One provider instance must own the state directory. Its lock is not distributed.
"""

from __future__ import annotations

import hashlib
import hmac
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import fcntl
from importlib.metadata import version
import json
import math
import os
from pathlib import Path
import secrets
import stat
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import anyio
from authlib.integrations.base_client.errors import OAuthError
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.oauth_proxy.models import JTIMapping, UpstreamTokenSet
from fastmcp.server.auth.oauth_proxy.upstream import AsyncOAuth2Client
from fastmcp.server.auth.providers.google import GoogleProvider
from key_value.aio.adapters.pydantic import PydanticAdapter
from mcp.server.auth.provider import AuthorizationCode, RefreshToken, RegistrationError, TokenError
from mcp.server.auth.settings import RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import BaseModel
import httpx2
from starlette.datastructures import Headers, QueryParams
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from .google_verifier import BoundedGoogleTokenVerifier, GoogleVerificationUnavailableMiddleware
from .oauth_connect import GoogleTokenHTTP


AUTH_AUDIT_MAX_BYTES = 64 * 1024
_CALLBACK_PARAMETER_NAMES = frozenset({"code", "state", "iss", "error", "error_description", "error_uri"})
_REDIRECT_REQUEST_LIMIT = 16 * 1024


@dataclass
class _RegistrationRequest:
    body: bytearray = field(default_factory=bytearray)
    complete: bool = False
    oversized: bool = False


_registration_request: ContextVar[_RegistrationRequest | None] = ContextVar("registration_request", default=None)


def preserve_registration_body(app):
    """Observe the original body as the native DCR route reads it."""
    async def wrapped(scope, receive, send):
        if scope["method"] != "POST":
            return await app(scope, receive, send)
        request = _RegistrationRequest()
        marker = _registration_request.set(request)

        async def observe():
            message = await receive()
            if message["type"] == "http.request" and not request.oversized:
                chunk = message.get("body", b"")
                if len(chunk) > _REDIRECT_REQUEST_LIMIT - len(request.body):
                    request.oversized = True
                    request.body.clear()
                else:
                    request.body.extend(chunk)
                    request.complete = not message.get("more_body", False)
            return message

        try:
            await app(scope, observe, send)
        finally:
            _registration_request.reset(marker)
    return wrapped


def _unique_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate registration metadata field")
        result[key] = value
    return result


def registration_redirects(client: OAuthClientInformationFull) -> list[str]:
    """Only accept original URI strings that survived native parsing unchanged."""
    parsed = [str(uri) for uri in client.redirect_uris or []]
    request = _registration_request.get()
    if request is None:
        return parsed  # Internal callers supply a typed client, not an HTTP request.
    if not request.complete or request.oversized:
        raise ValueError("registration metadata could not be checked")
    try:
        raw = json.loads(request.body, object_pairs_hook=_unique_json_keys)
    except (ValueError, RecursionError):
        raise ValueError("registration metadata could not be checked") from None
    if not isinstance(raw, dict) or raw.get("redirect_uris") != parsed:
        raise ValueError("registration callback strings are invalid or were normalized")
    return parsed


def _exact_authorization(app, provider):
    """Check original authorization parameters before the SDK can redirect."""
    def denied():
        return JSONResponse({"error": "invalid_request", "error_description": "An exact registered callback is required"},
                            status_code=400, headers={"Cache-Control": "no-store"})

    async def wrapped(scope, receive, send):
        method = scope["method"]
        if method not in {"GET", "POST", "HEAD"}:
            return await app(scope, receive, send)
        forwarded = receive
        if method == "GET":
            query = scope.get("query_string", b"")
            if len(query) > _REDIRECT_REQUEST_LIMIT:
                return await denied()(scope, receive, send)
            params = QueryParams(query)
        else:
            content_types = Headers(scope=scope).getlist("content-type")
            if (len(content_types) != 1
                    or content_types[0].split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded"):
                return await denied()(scope, receive, send)
            buffer = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunk = message.get("body", b"")
                if len(chunk) > _REDIRECT_REQUEST_LIMIT - len(buffer):
                    return await denied()(scope, receive, send)
                buffer.extend(chunk)
                if not message.get("more_body", False):
                    break
            encoded = bytes(buffer)
            sent = False

            async def original_body():
                return {"type": "http.request", "body": encoded, "more_body": False}

            async def replay():
                nonlocal sent
                if sent:
                    return await receive()
                sent = True
                return await original_body()

            try:
                params = await Request(scope, receive=original_body).form()
            except Exception:
                return await denied()(scope, receive, send)
            forwarded = replay
        ids = params.getlist("client_id")
        redirects = params.getlist("redirect_uri")
        if len(ids) > 1 or len(redirects) > 1:
            return await denied()(scope, receive, send)
        if redirects and not provider._validate_client_redirect_uri(redirects[0]):
            return await denied()(scope, receive, send)
        client = await provider.get_client(ids[0]) if ids and ids[0] else None
        if client is not None:
            registered = [str(uri) for uri in client.redirect_uris or []]
            if redirects:
                valid = redirects[0] in registered
            else:
                valid = len(registered) == 1 and provider._validate_client_redirect_uri(registered[0])
            if not valid:
                return await denied()(scope, receive, send)
        return await app(scope, forwarded, send)
    return wrapped


def _append_auth_audit(path: Path, record: dict) -> None:
    """Append sanitized structural facts only, or leave an unsafe/full file alone.

    The caller owns error handling. Existing files and directories are never
    chmod'ed, replaced, followed through a symlink, or truncated for rotation.
    A nonblocking lock keeps the size check and append bounded across writers.
    """
    encoded = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        parent = os.fstat(parent_fd)
        if parent.st_uid != os.getuid() or stat.S_IMODE(parent.st_mode) != 0o700:
            return
        fd = os.open(path.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=parent_fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size + len(encoded) > AUTH_AUDIT_MAX_BYTES):
                return
            os.write(fd, encoded)
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _public_revocation(app):
    """Supply the optional secret the pinned SDK mistakenly marks required.

    All proxy DCR clients use auth method 'none'. Stream a default form field
    through the ORIGINAL route, retaining its CORS and request-body limit.
    No body is buffered here, and no authentication check is bypassed.
    """
    async def wrapped(scope, receive, send):
        headers = scope.get("headers", [])
        content_type = dict(headers).get(b"content-type", b"").split(b";", 1)[0].strip()
        if scope.get("method") != "POST" or content_type != b"application/x-www-form-urlencoded":
            return await app(scope, receive, send)
        forwarded_scope = {**scope, "headers": [(key, value) for key, value in headers if key != b"content-length"]}

        async def receive_form():
            message = await receive()
            if message["type"] == "http.request" and not message.get("more_body", False):
                return {**message, "body": message.get("body", b"") + b"&client_secret="}
            return message

        await app(forwarded_scope, receive_form, send)
    return wrapped


class _Link(BaseModel):
    token_hash: str
    client_id: str
    scopes: list[str]
    subject: str
    expires_at: float
    # A real upstream limit must never become a sliding local limit.
    upstream_expires_at: float | None = None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _session_id(token: str) -> str | None:
    pieces = token.split(".") if len(token) <= 256 else []
    if (len(pieces) != 3 or pieces[0] != "gmr1" or len(pieces[1]) != 43 or len(pieces[2]) != 64
            or any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
                   for character in pieces[1] + pieces[2])):
        return None
    return pieces[1]


class StableGoogleProvider(GoogleProvider):
    """Persistent Google linking with immediate local session revocation.

    Use exactly one process and the existing private encrypted client_storage.
    The default idle lifetime is one year, matching FastMCP's fallback. A real
    Google refresh expiry, if supplied, remains an upper bound.
    """

    def __init__(self, *, refresh_idle_seconds: int = 365 * 86400,
                 auth_audit_file: Path | None = None, token_verification_max_attempts: int = 2,
                 token_verification_cache_seconds: float = 0.0, **kwargs: Any):
        if version("fastmcp") != "4.2.2":
            raise RuntimeError("StableGoogleProvider requires reviewed FastMCP 4.2.2")
        if type(refresh_idle_seconds) is not int or refresh_idle_seconds < 1:
            raise ValueError("refresh idle lifetime must be a positive integer")
        super().__init__(**kwargs)
        self.revocation_options = RevocationOptions(enabled=True)
        self._link_idle_seconds = refresh_idle_seconds
        self._link_lock = anyio.Lock()
        self._auth_audit_file = Path(auth_audit_file) if auth_audit_file is not None else None
        self._token_validator = BoundedGoogleTokenVerifier(
            self._token_validator, audit=self._audit_google_verification, max_attempts=token_verification_max_attempts,
            cache_ttl_seconds=token_verification_cache_seconds,
        )
        self._links = PydanticAdapter(
            key_value=self._client_storage, pydantic_model=_Link,
            default_collection="gemini-persistent-links-v1", raise_on_validation_error=True,
        )

    def _create_upstream_oauth_client(self):
        # The pinned factory allocates and owns a fresh HTTP client per grant.
        # Injected clients use their own factory and retain their own lifecycle.
        native = super()._create_upstream_oauth_client()
        if type(native) is AsyncOAuth2Client and type(native._client) is httpx2.AsyncClient:
            native._client = GoogleTokenHTTP(native._client)
        return native

    async def _try_transparent_refresh(self, upstream_token_set: UpstreamTokenSet) -> UpstreamTokenSet:
        # FastMCP mutates this object during both explicit and transparent refresh.
        previous_token = upstream_token_set.access_token
        refreshed = await super()._try_transparent_refresh(upstream_token_set)
        if refreshed.access_token != previous_token:
            self._token_validator.invalidate(previous_token)
        return refreshed

    def _audit_google_verification(self, record: dict) -> None:
        if self._auth_audit_file is not None:
            _append_auth_audit(self._auth_audit_file, {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"), **record,
            })

    def get_middleware(self):
        return [Middleware(GoogleVerificationUnavailableMiddleware), *super().get_middleware()]

    def _validate_client_redirect_uri(self, redirect_uri: str) -> bool:
        return redirect_uri in (self._allowed_client_redirect_uris or ())

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        try:
            redirects = registration_redirects(client_info)
        except ValueError:
            raise RegistrationError("invalid_redirect_uri", "An exact registered callback is required") from None
        if not redirects or not all(self._validate_client_redirect_uri(uri) for uri in redirects):
            raise RegistrationError("invalid_redirect_uri", "An exact registered callback is required")
        await super().register_client(client_info)

    async def _handle_idp_callback(self, request):
        transaction = None
        if self._auth_audit_file is not None:
            try:
                transaction_id = request.query_params.get("state")
                if transaction_id and len(transaction_id) <= 128:
                    candidate = await self._transaction_store.get(key=transaction_id)
                    binding_valid = candidate is not None and (
                        self._require_authorization_consent not in (True, "remember")
                        or bool(candidate.consent_token and self._verify_consent_binding_cookie(
                            request, transaction_id, candidate.consent_token))
                    )
                    if binding_valid:
                        transaction = candidate
            except Exception:
                pass  # Diagnostics must never change the original OAuth flow.
        response = await super()._handle_idp_callback(request)
        if transaction is not None:
            try:
                await self._audit_callback_response(transaction, response)
            except Exception:
                pass  # Includes parsing, storage reads, file permissions and I/O.
        return response

    async def _audit_callback_response(self, transaction, response) -> None:
        location = urlsplit(response.headers.get("location", ""))
        expected = urlsplit(transaction.client_redirect_uri)
        parameters = parse_qs(location.query, keep_blank_values=True, max_num_fields=16,
                              encoding="utf-8", errors="strict")
        states, issuers, codes = (parameters.get(name, []) for name in ("state", "iss", "code"))
        registered = await self.get_client(transaction.client_id)
        registered_redirect = bool(registered and any(
            str(uri) == transaction.client_redirect_uri for uri in registered.redirect_uris or []))
        target_matches = location._replace(query="", fragment="") == expected._replace(query="", fragment="")
        saved_code = await self._code_store.get(key=codes[0]) if len(codes) == 1 and codes[0] else None
        code_matches = bool(saved_code and saved_code.client_id == transaction.client_id
                            and saved_code.redirect_uri == transaction.client_redirect_uri
                            and saved_code.code_challenge == transaction.code_challenge
                            and saved_code.code_challenge_method == transaction.code_challenge_method)
        record = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "response_status": response.status_code,
            "transaction_exists": True,
            "original_state_nonempty": bool(transaction.client_state),
            "location_matches_registered_redirect": registered_redirect and target_matches,
            "state_parameter_single": len(states) == 1,
            "state_matches_transaction": len(states) == 1 and hmac.compare_digest(
                states[0].encode("utf-8"), transaction.client_state.encode("utf-8")),
            "issuer_parameter_single": len(issuers) == 1,
            "issuer_matches_metadata": issuers == [str(self.issuer_url)],
            "parameter_names": sorted(_CALLBACK_PARAMETER_NAMES.intersection(parameters)),
            "unknown_parameters_present": bool(set(parameters) - _CALLBACK_PARAMETER_NAMES),
            "code_parameter_single": len(codes) == 1,
            "code_present": len(codes) == 1 and bool(codes[0]),
            "error_present": "error" in parameters,
            "original_pkce_s256": transaction.code_challenge_method == "S256" and bool(transaction.code_challenge),
            "downstream_code_persisted": code_matches,
            "upstream_access_present": bool(code_matches and saved_code.idp_tokens.get("access_token")),
            "upstream_refresh_present": bool(code_matches and saved_code.idp_tokens.get("refresh_token")),
        }
        _append_auth_audit(self._auth_audit_file, record)

    async def _load_link(self, token: str, client_id: str) -> tuple[str, _Link] | None:
        session = _session_id(token)
        if session is None:
            return None
        link = await self._links.get(key=session)
        if (link is None or link.client_id != client_id or link.expires_at <= time.time()
                or not hmac.compare_digest(link.token_hash, _digest(token))):
            return None
        return session, link

    def _access_lifetime(self, now: float, *deadlines: float | None) -> int:
        limits = [deadline - now for deadline in deadlines if deadline is not None]
        if self._fastmcp_access_token_expiry_seconds is not None:
            limits.append(self._fastmcp_access_token_expiry_seconds)
        seconds = math.floor(min(limits))
        if seconds < 1:
            raise TokenError("invalid_grant", "Google access authorization has expired")
        return seconds

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        async with self._link_lock:
            code = await self._code_store.get(key=authorization_code.code)
            if code is None or not code.idp_tokens.get("refresh_token"):
                raise TokenError("invalid_grant", "Google offline authorization is required")
            identity = await self._token_validator.verify_token(code.idp_tokens["access_token"])
            if identity is None or not identity.claims.get("sub"):
                raise TokenError("invalid_grant", "Google identity verification failed")
            now = time.time()
            upstream_limit = code.idp_tokens.get("refresh_expires_in")
            hard_expiry = code.created_at + int(upstream_limit) if upstream_limit is not None else None
            deadline = min(now + self._link_idle_seconds, hard_expiry if hard_expiry is not None else math.inf)
            expires_in = code.idp_tokens.get("expires_in", self._fallback_access_token_expiry_seconds or 3600)
            access_ttl = self._access_lifetime(now, code.created_at + int(expires_in), identity.expires_at, deadline)
            # The pinned proxy normally decouples the JWT lifetime when refresh is
            # available. Apply this exchange's cap under the same lock as refresh.
            configured_lifetime = self._fastmcp_access_token_expiry_seconds
            self._fastmcp_access_token_expiry_seconds = access_ttl
            try:
                tokens = await super().exchange_authorization_code(client, authorization_code)
            finally:
                self._fastmcp_access_token_expiry_seconds = configured_lifetime
            payload = self.jwt_issuer.verify_token(tokens.refresh_token, expected_token_use="refresh")
            mapping = await self._jti_mapping_store.get(key=payload["jti"])
            if mapping is None or client.client_id is None:
                raise TokenError("invalid_grant", "Google session is unavailable")
            token = f"gmr1.{mapping.upstream_token_id}.{secrets.token_urlsafe(48)}"
            await self._links.put(key=mapping.upstream_token_id, value=_Link(
                token_hash=_digest(token), client_id=client.client_id,
                scopes=tokens.scope.split() if tokens.scope else [], subject=identity.claims["sub"],
                expires_at=deadline, upstream_expires_at=hard_expiry,
            ), ttl=max(1, math.ceil(deadline - now)))
            # Never leave a second, rotating refresh credential usable downstream.
            await self._refresh_token_store.delete(key=_digest(tokens.refresh_token))
            await self._jti_mapping_store.delete(key=payload["jti"])
            return tokens.model_copy(update={"refresh_token": token})

    async def load_refresh_token(self, client: OAuthClientInformationFull,
                                 refresh_token: str) -> RefreshToken | None:
        loaded = await self._load_link(refresh_token, client.client_id or "")
        if loaded is None:
            return None
        _, link = loaded
        return RefreshToken(token=refresh_token, client_id=link.client_id,
                            scopes=link.scopes, expires_at=math.ceil(link.expires_at))

    async def exchange_refresh_token(self, client: OAuthClientInformationFull,
                                     refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        async with self._link_lock:
            loaded = await self._load_link(refresh_token.token, client.client_id or "")
            if loaded is None:
                raise TokenError("invalid_grant", "Refresh authorization is unavailable")
            session, link = loaded
            if not set(scopes).issubset(link.scopes) or not set(self.required_scopes).issubset(scopes):
                raise TokenError("invalid_scope", "Refresh scope is not permitted")
            upstream = await self._upstream_token_store.get(key=session)
            if upstream is None or not upstream.refresh_token:
                raise TokenError("invalid_grant", "Google session is unavailable")
            try:
                upstream = await self._try_transparent_refresh(upstream)
            except OAuthError as error:
                if error.error == "invalid_grant":
                    await self._delete_link(session)
                    raise TokenError("invalid_grant", "Google refresh authorization failed") from None
                raise HTTPException(503, "Google authorization temporarily unavailable") from None
            except (httpx2.RequestError, httpx2.HTTPStatusError):
                raise HTTPException(503, "Google authorization temporarily unavailable") from None
            identity = await self._token_validator.verify_token(upstream.access_token)
            if (identity is None or identity.claims.get("sub") != link.subject
                    or not set(scopes).issubset(identity.scopes) or upstream.expires_at <= time.time()):
                raise TokenError("invalid_grant", "Google identity verification failed")
            now = time.time()
            deadline = min(now + self._link_idle_seconds, link.upstream_expires_at or math.inf)
            if deadline <= now:
                raise TokenError("invalid_grant", "Google refresh authorization has expired")
            access_ttl = self._access_lifetime(now, upstream.expires_at, identity.expires_at, deadline)
            jti = secrets.token_urlsafe(32)
            access = self.jwt_issuer.issue_access_token(client_id=link.client_id, scopes=scopes,
                                                        jti=jti, expires_in=access_ttl)
            # Persist upstream before extending the stable handle. A lost response
            # or crash never consumes that handle; the same credential can retry.
            upstream.refresh_token_expires_at = deadline
            await self._upstream_token_store.put(key=session, value=upstream,
                                                 ttl=max(math.ceil(deadline - now), access_ttl, 1))
            await self._jti_mapping_store.put(key=jti, value=JTIMapping(
                jti=jti, upstream_token_id=session, created_at=now), ttl=access_ttl)
            link.expires_at = deadline
            await self._links.put(key=session, value=link, ttl=max(1, math.ceil(deadline - now)))
            return OAuthToken(access_token=access, token_type="Bearer", expires_in=access_ttl,
                              refresh_token=refresh_token.token, scope=" ".join(scopes))

    async def load_access_token(self, token: str) -> AccessToken | None:
        async with self._link_lock:
            identity = await super().load_access_token(token)
            if identity is None:
                return None
            payload = self.jwt_issuer.verify_token(token)
            mapping = await self._jti_mapping_store.get(key=payload["jti"])
            link = await self._links.get(key=mapping.upstream_token_id) if mapping else None
            if (link is None or link.expires_at <= time.time()
                    or link.client_id != payload.get("client_id") or link.subject != identity.claims.get("sub")):
                return None
            scopes = set(payload.get("scope", "").split())
            return identity.model_copy(update={
                "token": token, "scopes": [scope for scope in identity.scopes if scope in scopes],
                "expires_at": min(identity.expires_at or payload["exp"], payload["exp"]),
            })

    async def _delete_link(self, session: str) -> None:
        # Deleting the upstream record first invalidates every access JTI for
        # this link, including tokens issued before the most recent refresh.
        upstream = await self._upstream_token_store.get(key=session)
        if upstream is not None and upstream.access_token:
            self._token_validator.invalidate(upstream.access_token)
        await self._upstream_token_store.delete(key=session)
        await self._links.delete(key=session)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        async with self._link_lock:
            if isinstance(token, RefreshToken):
                loaded = await self._load_link(token.token, token.client_id)
                if loaded is not None:
                    await self._delete_link(loaded[0])
                return
            payload = self.jwt_issuer.verify_token(token.token)
            mapping = await self._jti_mapping_store.get(key=payload["jti"])
            if mapping is not None:
                await self._delete_link(mapping.upstream_token_id)

    def get_routes(self, mcp_path: str | None = None):
        routes = super().get_routes(mcp_path)
        for route in routes:
            path = getattr(route, "path", None)
            if path == "/register":
                route.app = preserve_registration_body(route.app)
            elif path == "/authorize":
                route.app = _exact_authorization(route.app, self)
            elif path == "/revoke":
                route.app = _public_revocation(route.app)
        return routes
