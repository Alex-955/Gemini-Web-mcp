"""Native FastMCP discovery for operator-confirmed callback capture only.

No real Google credentials, client registrations, tokens, or workspace tools are
loaded. The same framework as the real service handles HTTP, discovery, challenge,
JSON-RPC transport and chunked bodies. DCR can only publish a private proposal.
"""

from __future__ import annotations

import asyncio
from contextvars import ContextVar
import hashlib
import json
import os
from pathlib import Path
import secrets
from urllib.parse import urlsplit

from fastmcp import FastMCP
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.providers.google import GoogleProvider
from key_value.aio.stores.memory import MemoryStore
from mcp.server.auth.provider import (
    AuthorizationCode, AuthorizationParams, AuthorizeError, RefreshToken,
    RegistrationError, TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
import uvicorn

from .config import PRODUCT_NAME, Settings, require_external_control_plane
from .remote_auth import preserve_registration_body, registration_redirects


class CaptureProvider(GoogleProvider):
    """Use Google's native public-client metadata with every grant disabled."""

    def __init__(self, origin: str, candidate_file: Path):
        if os.path.lexists(candidate_file):
            raise FileExistsError("refusing to replace an existing callback proposal")
        super().__init__(
            client_id="capture-has-no-upstream.apps.googleusercontent.com",
            base_url=origin, required_scopes=["openid"], valid_scopes=["openid"],
            client_storage=MemoryStore(), jwt_signing_key=secrets.token_bytes(32),
            allowed_client_redirect_uris=[], enable_cimd=False,
        )
        self.candidate_file = candidate_file
        self.captured = asyncio.Event()
        self._capture_lock = asyncio.Lock()
        self._published_here: ContextVar[bool] = ContextVar("capture_published_here", default=False)
        self._registration_diagnostic: ContextVar[dict | None] = ContextVar("capture_registration_diagnostic", default=None)

    async def get_client(self, client_id: str) -> None:
        return None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        # Local import avoids bootstrap -> capture -> bootstrap import cycles.
        from .bootstrap import validate_callbacks, write_private

        diagnostic = self._registration_diagnostic.get()
        if diagnostic is not None:
            diagnostic["provider_reached"] = True
        try:
            callbacks = validate_callbacks(registration_redirects(client_info))
        except ValueError as error:
            if diagnostic is not None:
                diagnostic["callback_rejection_reason"] = str(error)
            raise RegistrationError("invalid_redirect_uri", "An exact official callback is required") from None
        async with self._capture_lock:
            if not os.path.lexists(self.candidate_file):
                write_private(self.candidate_file, {"redirect_uris": callbacks})
                self._published_here.set(True)
        raise RegistrationError("invalid_redirect_uri", "Local operator confirmation is required before linking")

    def get_routes(self, mcp_path: str | None = None):
        routes = super().get_routes(mcp_path)
        for route in routes:
            if getattr(route, "path", None) == "/register":
                route.app = preserve_registration_body(route.app)
        return routes

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        raise AuthorizeError("access_denied", "Callback capture cannot authorize clients")

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str) -> None:
        return None

    async def exchange_authorization_code(self, client: OAuthClientInformationFull,
                                          authorization_code: AuthorizationCode) -> OAuthToken:
        raise TokenError("invalid_grant", "Callback capture cannot issue tokens")

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> None:
        return None

    async def exchange_refresh_token(self, client: OAuthClientInformationFull,
                                     refresh_token: RefreshToken, scopes: list[str]) -> OAuthToken:
        raise TokenError("invalid_grant", "Callback capture cannot issue tokens")

    async def load_access_token(self, token: str) -> None:
        return None

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        return None


def create_capture_app(origin: str, candidate_file: Path):
    """Return an ASGI app and its capture signal; no filesystem tools exist."""
    provider = CaptureProvider(origin, candidate_file)
    native = FastMCP(PRODUCT_NAME, auth=provider, tasks=False).http_app(
        path="/mcp", stateless_http=True, json_response=True,
        host_origin_protection=True,
        allowed_hosts=["127.0.0.1", "localhost", urlsplit(origin).hostname],
        allowed_origins=[origin, "https://gemini.google.com"],
    )

    async def app(scope, receive, send):
        marker = provider._published_here.set(False)
        diagnostic = {"provider_reached": False}
        diagnostic_marker = provider._registration_diagnostic.set(diagnostic)
        request_body = bytearray()
        response_body = bytearray()
        auditing = scope.get("type") == "http" and scope.get("method") == "POST" and scope.get("path") == "/register"

        async def receive_audited():
            message = await receive()
            if auditing and message["type"] == "http.request" and len(request_body) <= 16384:
                request_body.extend(message.get("body", b"")[:16385 - len(request_body)])
            return message

        async def send_audited(message):
            if auditing and message["type"] == "http.response.body" and len(response_body) <= 2048:
                response_body.extend(message.get("body", b"")[:2049 - len(response_body)])
            await send(message)

        try:
            await native(scope, receive_audited, send_audited)
            if auditing:
                from .bootstrap import write_private

                audit_file = candidate_file.parent / "registration-diagnostic.json"
                if not os.path.lexists(audit_file):
                    if len(request_body) <= 16384:
                        try:
                            body = json.loads(request_body)
                            callbacks = body.get("redirect_uris", [])
                            diagnostic["metadata_fields"] = [name for name in (
                                "redirect_uris", "scope", "token_endpoint_auth_method", "grant_types", "response_types"
                            ) if name in body]
                            diagnostic["redirect_count"] = len(callbacks) if isinstance(callbacks, list) else None
                            diagnostic["redirect_summaries"] = []
                            for uri in callbacks[:6] if isinstance(callbacks, list) else []:
                                if not isinstance(uri, str):
                                    continue
                                parsed = urlsplit(uri)
                                diagnostic["redirect_summaries"].append({
                                    "scheme": parsed.scheme, "host": parsed.hostname, "path_prefix": parsed.path[:3],
                                    "has_query": bool(parsed.query), "has_fragment": bool(parsed.fragment),
                                    "contains_percent": "%" in uri, "explicit_port": bool(parsed.port),
                                    "has_userinfo": parsed.username is not None,
                                    "sha256": hashlib.sha256(uri.encode()).hexdigest(),
                                })
                            method = body.get("token_endpoint_auth_method")
                            diagnostic["token_endpoint_auth_method"] = method if method in {None, "none", "client_secret_post", "client_secret_basic", "private_key_jwt"} else "other"
                        except (ValueError, TypeError, AttributeError):
                            diagnostic["request_metadata_parsed"] = False
                    try:
                        error = json.loads(response_body).get("error")
                        diagnostic["response_error"] = error if error in {"invalid_redirect_uri", "invalid_client_metadata", "invalid_request"} else "other"
                    except (ValueError, TypeError, AttributeError):
                        pass
                    try:
                        write_private(audit_file, diagnostic)
                    except (OSError, ValueError):
                        pass
            # The DCR handler has returned its complete HTTP 400 response.
            # Signal only the request that actually published the proposal.
            if provider._published_here.get():
                provider.captured.set()
        finally:
            provider._registration_diagnostic.reset(diagnostic_marker)
            provider._published_here.reset(marker)

    return app, provider


def capture_once(settings: Settings, candidate_file: Path, timeout: int) -> None:
    """Bind only loopback, wait for one proposal, then gracefully stop uvicorn."""
    if type(timeout) is not int or not 0 <= timeout <= 600:
        raise ValueError("capture timeout must be 0 (wait for proposal) or between 1 and 600 seconds")
    if settings.host != "127.0.0.1":
        raise ValueError("callback capture must bind to loopback")
    require_external_control_plane(settings, candidate_file.parent)
    app, provider = create_capture_app(settings.public_url, candidate_file)

    async def run():
        server = uvicorn.Server(uvicorn.Config(
            app, host="127.0.0.1", port=settings.port, proxy_headers=False,
            access_log=False, log_level="warning", timeout_graceful_shutdown=2,
        ))
        serving = asyncio.create_task(server.serve())
        captured = asyncio.create_task(provider.captured.wait())
        try:
            await asyncio.wait({serving, captured}, timeout=timeout or None, return_when=asyncio.FIRST_COMPLETED)
            if serving.done():
                await serving
            if not provider.captured.is_set():
                raise TimeoutError("callback capture timed out; no workspace tools were exposed")
        finally:
            captured.cancel()
            await asyncio.gather(captured, return_exceptions=True)
            server.should_exit = True
            await asyncio.wait_for(serving, timeout=5)

    asyncio.run(run())
