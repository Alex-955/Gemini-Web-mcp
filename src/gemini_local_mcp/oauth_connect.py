"""One fresh connection for a native Google grant whose POST has not started."""

from __future__ import annotations

import ssl

import anyio
import httpcore2
import httpx2
from fastmcp.server.auth.oauth_proxy.models import HTTP_TIMEOUT_SECONDS

GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_CONNECT_PHASES = {"connection.connect_tcp.failed", "connection.start_tls.failed", "proxy.start_tls.failed"}
_SEND_HEADERS = {"http11.send_request_headers.started", "http2.send_request_headers.started"}
_CONNECT_LIMIT = 5.0


class _ConnectTrace:
    def __init__(self):
        self.failure = None
        self.target_started = False
        self.stream = None

    async def __call__(self, event, info):
        if event == "connection.connect_tcp.complete":
            self.stream = info.get("return_value")
        elif event in _SEND_HEADERS:
            if getattr(info.get("request"), "method", None) != b"CONNECT":
                self.target_started = True
        elif event in _CONNECT_PHASES:
            error = info.get("exception")
            if isinstance(error, (httpcore2.ConnectError, httpcore2.ConnectTimeout)):
                if not isinstance(error.__cause__, ssl.SSLCertVerificationError):
                    self.failure = error

    def permits(self, error):
        return not self.target_started and self.failure is not None and self.failure is error.__cause__


class GoogleTokenHTTP:
    """Own the HTTP client built by the pinned upstream factory for a single grant.

    Keeping the selected pool preserves its original proxy/no_proxy choice and
    TLS context. FastMCP creates one client per upstream transaction.
    """

    def __init__(self, client: httpx2.AsyncClient):
        self.client = client

    async def aclose(self):
        await self.client.aclose()

    async def post(self, url, *, data, headers):
        if (url != GOOGLE_TOKEN_URL or type(data) is not dict
                or data.get("grant_type") not in ("authorization_code", "refresh_token")
                or headers.get("Content-Type") != "application/x-www-form-urlencoded;charset=UTF-8"):
            return await self.client.post(url, data=data, headers=headers)
        transport = self.client._transport_for_url(httpx2.URL(url))
        if (type(transport) is not httpx2.AsyncHTTPTransport or
                type(transport._pool) not in (httpcore2.AsyncConnectionPool, httpcore2.AsyncHTTPProxy)):
            return await self.client.post(url, data=data, headers=headers)

        original = self.client.timeout.as_dict()
        budget = min([HTTP_TIMEOUT_SECONDS, *(seconds for seconds in original.values() if seconds is not None)])
        try:
            with anyio.fail_after(budget) as scope:
                for attempt in range(2):
                    remaining = scope.deadline - anyio.current_time()
                    if remaining <= 0:
                        raise TimeoutError
                    phases = {name: remaining if seconds is None else min(seconds, remaining)
                              for name, seconds in original.items()}
                    phases["connect"] = min(_CONNECT_LIMIT, phases["connect"])
                    trace = _ConnectTrace()
                    try:
                        return await self.client.post(url, data=data, headers=headers,
                                                      timeout=httpx2.Timeout(**phases), extensions={"trace": trace})
                    except (httpx2.ConnectError, httpx2.ConnectTimeout) as error:
                        if attempt or not trace.permits(error):
                            raise
                        # A failed tunnel TLS upgrade can leave its CONNECT
                        # socket in the pool. Close physical connections only.
                        try:
                            for connection in transport._pool.connections:
                                await connection.aclose()
                        except Exception:
                            raise error
                    except anyio.get_cancelled_exc_class():
                        # During direct TLS the pool may not yet own its TCP
                        # stream. Preserve caller cancellation and close it.
                        if trace.stream is not None and not trace.target_started:
                            try:
                                await anyio.aclose_forcefully(trace.stream)
                            except Exception:
                                pass
                        raise
        except TimeoutError:
            raise httpx2.TimeoutException("Google token endpoint deadline exceeded") from None
