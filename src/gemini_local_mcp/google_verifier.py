"""Bounded tokeninfo GET recovery around the pinned native Google verifier.

Google's native audience/subject/scope/expiry checks remain authoritative.
The adapter cannot issue credentials and never retries OAuth POST requests.
"""

from __future__ import annotations

from contextlib import AsyncExitStack
from contextvars import ContextVar
from dataclasses import dataclass, field
import hashlib
import math
import time
from typing import Callable

import anyio
from fastmcp.server.auth import AccessToken, TokenVerificationError, TokenVerifier
from fastmcp.server.auth.providers.google import GoogleTokenVerifier
from fastmcp.utilities.token_cache import TokenCache
import httpx2
from starlette.responses import JSONResponse


TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
RETRY_BACKOFF_SECONDS = 0.2
_CACHE_MAX_ENTRIES = 64
_CACHE_MAX_TTL_SECONDS = 300
_UNAVAILABLE = "Google token verification temporarily unavailable"
_RETRYABLE = (
    httpx2.ConnectError, httpx2.ReadError, httpx2.WriteError, httpx2.RemoteProtocolError,
    httpx2.ConnectTimeout, httpx2.ReadTimeout, httpx2.WriteTimeout, httpx2.PoolTimeout,
)


def _network_reason(error: Exception) -> str:
    for kind, name in (
        (httpx2.ConnectTimeout, "connect_timeout"), (httpx2.ReadTimeout, "read_timeout"),
        (httpx2.WriteTimeout, "write_timeout"), (httpx2.PoolTimeout, "pool_timeout"),
        (httpx2.ConnectError, "connect_error"), (httpx2.ReadError, "read_error"),
        (httpx2.WriteError, "write_error"), (httpx2.RemoteProtocolError, "remote_protocol_error"),
        (httpx2.ProxyError, "proxy_error"),
    ):
        if isinstance(error, kind):
            return name
    return "request_error" if isinstance(error, httpx2.RequestError) else "client_error"


class _SafeRequestFailure(RuntimeError):
    """Its fixed message is safe even when the native verifier logs exceptions."""


@dataclass
class _Attempt:
    client: httpx2.AsyncClient
    deadline: float
    owned_client: AsyncExitStack | None = None
    unavailable: str | None = None
    attempts: int = 0
    statuses: list[int] = field(default_factory=list)
    network_errors: list[str] = field(default_factory=list)


class _GoogleHTTP:
    def __init__(self, context: ContextVar, max_attempts: int):
        self.context = context
        self.max_attempts = max_attempts

    async def get(self, url: str, **kwargs):
        state: _Attempt = self.context.get()
        tokeninfo = url == TOKENINFO_URL
        while True:
            remaining = state.deadline - anyio.current_time()
            if remaining <= 0:
                if tokeninfo:
                    state.unavailable = "deadline"
                raise _SafeRequestFailure(_UNAVAILABLE)
            # Preserve any shorter caller timeout, and cap every phase at the
            # remaining TOTAL verification budget, including a possible retry.
            original = state.client.timeout
            timeout = httpx2.Timeout(**{
                name: min(getattr(original, name) if getattr(original, name) is not None else remaining, remaining)
                for name in ("connect", "read", "write", "pool")
            })
            if tokeninfo:
                timeout.connect = min(timeout.connect, 5.0)
                state.attempts += 1
            try:
                response = await state.client.get(url, **{**kwargs, "timeout": timeout})
            except Exception as error:
                if not tokeninfo:
                    # The native optional-profile path may ignore this failure;
                    # do not expose network exception text to its logger.
                    raise _SafeRequestFailure("Google profile request unavailable") from None
                state.unavailable = _network_reason(error)
                state.network_errors.append(state.unavailable)
                if isinstance(error, _RETRYABLE) and state.attempts < self.max_attempts:
                    await self._backoff(state)
                    if state.owned_client is not None:
                        timeout = state.client.timeout
                        await state.owned_client.aclose()
                        state.client = await state.owned_client.enter_async_context(httpx2.AsyncClient(timeout=timeout))
                    continue
                raise _SafeRequestFailure(_UNAVAILABLE) from None
            if not tokeninfo:
                return response
            state.statuses.append(response.status_code)
            if response.status_code == 429 or 500 <= response.status_code <= 599:
                state.unavailable = "http_429" if response.status_code == 429 else "http_5xx"
                if state.attempts < self.max_attempts:
                    await response.aclose()
                    await self._backoff(state)
                    continue
            else:
                state.unavailable = None
            return response

    @staticmethod
    async def _backoff(state: _Attempt) -> None:
        delay = RETRY_BACKOFF_SECONDS * 2 ** (state.attempts - 1)
        if state.deadline - anyio.current_time() <= delay:
            state.unavailable = "deadline"
            raise _SafeRequestFailure(_UNAVAILABLE)
        await anyio.sleep(delay)


class BoundedGoogleTokenVerifier(TokenVerifier):
    """Keep native validation and distinguish unavailable from invalid.

    A native verifier is owned by exactly this wrapper. Its HTTP adapter is
    installed once; per-call clients, deadlines and outcomes are task-local.
    An externally supplied HTTP client remains caller-owned and is never closed.
    """

    def __init__(self, native: GoogleTokenVerifier, *, audit: Callable[[dict], None] | None = None,
                 max_attempts: int = 2, cache_ttl_seconds: float = 0.0):
        if type(max_attempts) is not int or not 1 <= max_attempts <= 3:
            raise ValueError("tokeninfo attempts must be between one and three")
        if (type(cache_ttl_seconds) not in (float, int) or not 0 <= cache_ttl_seconds <= _CACHE_MAX_TTL_SECONDS
                or not math.isfinite(cache_ttl_seconds)):
            raise ValueError("token verification cache lifetime must be between zero and 300 seconds")
        super().__init__(required_scopes=native.required_scopes)
        self._native = native
        self._source_client = native._http_client
        self._context = ContextVar("google_tokeninfo_attempt")
        native._http_client = _GoogleHTTP(self._context, max_attempts)
        # The native cache does not implement this adapter's scrubbed values and invalidation.
        native._cache = TokenCache(ttl_seconds=None)
        self._audit = audit
        self._cache_ttl_seconds = cache_ttl_seconds
        self._cache: dict[str, tuple[float, AccessToken]] = {}
        self._cache_generation = 0

    @staticmethod
    def _cache_key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _valid_cache_entry(entry: tuple[float, AccessToken], monotonic_now: float, wall_now: float) -> bool:
        deadline, identity = entry
        return monotonic_now < deadline and (identity.expires_at is None or wall_now < identity.expires_at)

    def invalidate(self, token: str) -> None:
        self._cache.pop(self._cache_key(token), None)
        self._cache_generation += 1

    def clear_cache(self) -> None:
        self._cache.clear()
        self._cache_generation += 1

    def _save_verification(self, key: str, identity: AccessToken) -> None:
        monotonic_now, wall_now = anyio.current_time(), time.time()
        ttl = self._cache_ttl_seconds
        if identity.expires_at is not None:
            ttl = min(ttl, identity.expires_at - wall_now)
        if ttl <= 0:
            return
        for old_key, entry in list(self._cache.items()):
            if not self._valid_cache_entry(entry, monotonic_now, wall_now):
                del self._cache[old_key]
        self._cache.pop(key, None)
        if len(self._cache) >= _CACHE_MAX_ENTRIES:
            del self._cache[next(iter(self._cache))]
        self._cache[key] = (monotonic_now + ttl, identity.model_copy(update={"token": ""}, deep=True))

    async def verify_token(self, token: str) -> AccessToken | None:
        state = None
        accepted = False
        outcome = "unavailable"
        try:
            cache_key = self._cache_key(token) if self._cache_ttl_seconds else None
            generation = self._cache_generation
            if cache_key is not None and (entry := self._cache.get(cache_key)) is not None:
                if self._valid_cache_entry(entry, anyio.current_time(), time.time()):
                    result = entry[1].model_copy(update={"token": token}, deep=True)
                    accepted = True
                    outcome = "cached"
                    return result
                del self._cache[cache_key]
            budget = self._native.timeout_seconds
            deadline = anyio.current_time() + budget
            with anyio.fail_after(budget):
                async with AsyncExitStack() as stack:
                    client = self._source_client
                    if client is None:
                        client = await stack.enter_async_context(httpx2.AsyncClient(timeout=budget))
                    state = _Attempt(client=client, deadline=deadline,
                                     owned_client=stack if self._source_client is None else None)
                    marker = self._context.set(state)
                    try:
                        result = await self._native.verify_token(token)
                    finally:
                        self._context.reset(marker)
            if state.unavailable is not None:
                raise TokenVerificationError(_UNAVAILABLE)
            accepted = result is not None
            outcome = "accepted" if accepted else "invalid"
            if result is not None and cache_key is not None and generation == self._cache_generation:
                self._save_verification(cache_key, result)
            return result
        except TimeoutError:
            if state is not None:
                state.unavailable = "deadline"
            raise TokenVerificationError(_UNAVAILABLE) from None
        except anyio.get_cancelled_exc_class():
            outcome = "cancelled"
            raise
        finally:
            if self._audit is not None:
                try:
                    self._audit({"event": "google_tokeninfo", "outcome": outcome, "accepted": accepted,
                                 "unavailable": outcome == "unavailable",
                                 "attempts": state.attempts if state else 0,
                                 "statuses": state.statuses if state else [],
                                 "network_errors": state.network_errors if state else [],
                                 "reason": state.unavailable if state and state.unavailable else outcome})
                except Exception:
                    pass


class GoogleVerificationUnavailableMiddleware:
    """Run outside AuthenticationMiddleware so operational errors become 503."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False

        async def observed_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, observed_send)
        except TokenVerificationError:
            if started:
                raise
            response = JSONResponse(
                {"error": "temporarily_unavailable", "error_description": _UNAVAILABLE},
                status_code=503, headers={"Cache-Control": "no-store", "Retry-After": "1"},
            )
            await response(scope, receive, send)
