"""
A2AClient — Python implementation of the AgentIAM A2A Client SDK.

Sprint 28 (Phase 5 — Uber-pattern Enhancement): Standardized A2A Client.

Acceptance criteria:
  - Auto-propagating actor chain via contextvars.ContextVar
  - STS token exchange with TTL-based caching
  - Exponential backoff retry on 5xx (3 attempts, 1 s / 2 s delays)
  - Non-retryable 4xx errors surface as StsExchangeError immediately
  - A2AHttpxTransport (optional httpx dependency) and A2AAiohttpMiddleware
  - Context isolation — no cross-request leakage via asyncio.gather

Requires:
  - Python 3.9+
  - aiohttp >= 3.8 (async HTTP, STS calls)
  - httpx is *optional* — A2AHttpxTransport is only usable if it is installed

Usage::

    import asyncio
    from agentiam import A2AClient

    client = A2AClient(
        sts_base_url="https://agentiam.example.com",
        agent_id="my-agent-uuid",
        get_svid=lambda: "eyJhbGciOiJSUzI1NiJ9...",
    )

    async def main():
        async with A2AClient.run({"actor_chain": [], "human_initiator": "alice@example.com"}):
            resp = await client.call(
                destination_spiffe_id="spiffe://example.com/eng/analyzer/prod-07",
                url="https://analyzer.internal/api/v1/analyze",
                method="POST",
                body={"input": "hello"},
            )
            print(resp.status)

    asyncio.run(main())
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import time
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
from typing import TYPE_CHECKING

try:
    import aiohttp
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "aiohttp is required for A2AClient. "
        "Install it with: pip install aiohttp"
    ) from exc

try:
    import httpx as _httpx
    _HTTPX_AVAILABLE = True
except ImportError:  # pragma: no cover
    _httpx = None  # type: ignore[assignment]
    _HTTPX_AVAILABLE = False

from typing_extensions import TypedDict

logger = logging.getLogger(__name__)

# ─── Header constants ─────────────────────────────────────────────────────────

A2A_AUTHORIZATION_HEADER = "Authorization"
A2A_ACTOR_CHAIN_HEADER = "X-Actor-Chain"

# ─── Types ────────────────────────────────────────────────────────────────────


class A2AContext(TypedDict, total=False):
    """
    Context propagated across agent-to-agent calls.

    Required:
        actor_chain: Ordered list of actor dicts representing the delegation
            chain up to this point.  Each dict typically contains ``agent_id``,
            ``spiffe_id``, and ``timestamp`` keys (schema is server-defined).

    Optional:
        human_initiator: Email / identifier of the human that triggered the
            root-level request.  Propagated verbatim through the chain.
    """

    actor_chain: List[Dict[str, Any]]
    human_initiator: str


# ─── Config ───────────────────────────────────────────────────────────────────


@dataclass
class A2AClientConfig:
    """
    Configuration for A2AClient.

    Attributes:
        sts_base_url: Base URL of the AgentIAM STS service, e.g.
            ``https://agentiam.example.com``.  The client will POST to
            ``{sts_base_url}/v1/sts/token``.
        agent_id: UUID that identifies this agent in the AgentIAM platform.
        get_svid: Callable (sync or async) that returns the current SPIFFE
            Verifiable Identity Document (JWT-SVID) as a string.  Called once
            per STS exchange; should return a fresh, valid SVID each time.
        max_retries: Number of STS token-exchange retry attempts after the
            initial failure (default 3 means up to 4 total attempts: 1 initial
            + 3 retries).  Only 5xx and network errors are retried.
        token_refresh_before_expiry_seconds: How many seconds before a cached
            token expires to proactively refresh it.  Defaults to 60.
    """

    sts_base_url: str
    agent_id: str
    get_svid: Callable[[], Union[str, Any]]  # sync or async, returns str
    max_retries: int = 3
    token_refresh_before_expiry_seconds: int = 60


# ─── Errors ───────────────────────────────────────────────────────────────────


class StsExchangeError(Exception):
    """
    Raised when the STS token exchange fails for a specific destination.

    Attributes:
        destination: The SPIFFE ID of the intended call destination.
        retries_attempted: How many retry attempts were made before giving up.
        status_code: The final HTTP status code returned by the STS service.
            May be 0 if the last failure was a network / timeout error.
    """

    def __init__(
        self,
        message: str,
        *,
        destination: str,
        retries_attempted: int,
        status_code: int,
    ) -> None:
        super().__init__(message)
        self.destination = destination
        self.retries_attempted = retries_attempted
        self.status_code = status_code

    def __repr__(self) -> str:
        return (
            f"StsExchangeError(destination={self.destination!r}, "
            f"retries_attempted={self.retries_attempted}, "
            f"status_code={self.status_code}, "
            f"message={str(self)!r})"
        )


# ─── Internal cache entry ─────────────────────────────────────────────────────


@dataclass
class _CachedToken:
    """Internal holder for a cached STS token and its metadata."""

    access_token: str
    actor_chain: List[Dict[str, Any]]
    expires_at: float  # Unix epoch seconds


# ─── Context variable (module-level singleton) ────────────────────────────────

_a2a_context_var: ContextVar[Optional[A2AContext]] = ContextVar(
    "a2a_context", default=None
)


# ─── A2AClient ────────────────────────────────────────────────────────────────


class A2AClient:
    """
    Auto-propagating agent-to-agent (A2A) client for the AgentIAM platform.

    Responsibilities
    ----------------
    1. Maintain an in-process STS token cache keyed by ``(agent_id, destination)``.
    2. Exchange SPIFFE SVIDs for short-lived bearer tokens at the STS endpoint,
       with exponential-backoff retry on transient (5xx / network) errors.
    3. Propagate the actor chain from the current :class:`A2AContext` through
       every outbound request automatically.
    4. Expose :meth:`run` as an async context manager so callers can install a
       context before fanning out to concurrent sub-tasks.

    Thread / task safety
    --------------------
    The class uses :mod:`contextvars` so each asyncio Task inherits an isolated
    copy of the context.  Concurrent ``asyncio.gather`` calls each see the same
    read-only chain but cannot pollute one another's context.
    """

    # Class-level ContextVar shared by all instances (one per process).
    _context_var: ContextVar[Optional[A2AContext]] = _a2a_context_var

    def __init__(self, config: Optional[A2AClientConfig] = None, **kwargs: Any) -> None:
        """
        Create an A2AClient.

        Args:
            config: An :class:`A2AClientConfig` instance.  If omitted, the
                remaining keyword arguments are forwarded to
                :class:`A2AClientConfig` directly (convenience form).
        """
        if config is None:
            config = A2AClientConfig(**kwargs)
        self._config = config
        # Token cache: key = (agent_id, destination_spiffe_id) → _CachedToken
        self._token_cache: Dict[Tuple[str, str], _CachedToken] = {}
        self._session: Optional[aiohttp.ClientSession] = None

    # ── Context management ────────────────────────────────────────────────────

    @classmethod
    @asynccontextmanager
    async def run(cls, context: A2AContext):
        """
        Async context manager that installs *context* as the active A2AContext
        for the duration of the ``async with`` block.

        The previous value is restored on exit, so nested ``run()`` calls are
        safe.  When used with ``asyncio.gather``, each task inherits a copy of
        the context automatically (standard Python contextvars behaviour).

        Example::

            async with A2AClient.run({"actor_chain": [], "human_initiator": "alice"}):
                # all A2AClient.call() invocations here will carry the chain
                await some_coroutine()
        """
        token = cls._context_var.set(context)
        try:
            yield
        finally:
            cls._context_var.reset(token)

    @classmethod
    def get_context(cls) -> Optional[A2AContext]:
        """Return the currently active :class:`A2AContext`, or ``None``."""
        return cls._context_var.get()

    @classmethod
    def set_context(cls, patch: Dict[str, Any]) -> None:
        """
        Merge *patch* into the currently active context.

        If no context is active a new one is created from the patch.  The
        updated context is set on the current Task's context (modifications are
        local to the calling task).

        Args:
            patch: Dict of fields to update, e.g.
                ``{"human_initiator": "bob@example.com"}``.
        """
        current = cls._context_var.get() or {}
        updated: A2AContext = {**current, **patch}  # type: ignore[misc]
        cls._context_var.set(updated)

    # ── Session management ────────────────────────────────────────────────────

    async def _get_session(self) -> aiohttp.ClientSession:
        """Lazily create and return a reusable aiohttp.ClientSession."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
        return self._session

    async def close(self) -> None:
        """Close the underlying aiohttp session and release resources."""
        if self._session and not self._session.closed:
            await self._session.close()

    async def __aenter__(self) -> "A2AClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    # ── SVID helper ──────────────────────────────────────────────────────────

    async def _get_svid(self) -> str:
        """
        Invoke the configured ``get_svid`` callable, supporting both sync and
        async implementations.

        Returns:
            The current JWT-SVID as a string.
        """
        result = self._config.get_svid()
        if inspect.isawaitable(result):
            result = await result
        return str(result)

    # ── STS exchange ─────────────────────────────────────────────────────────

    async def _exchange_token(
        self,
        destination: str,
        actor_chain: List[Dict[str, Any]],
        human_initiator: Optional[str],
    ) -> _CachedToken:
        """
        Perform a fresh STS token exchange for *destination*.

        Retries up to ``config.max_retries`` times on 5xx / network errors
        using a fixed 1 s / 2 s delay schedule.  4xx errors (except 429) are
        treated as fatal and surface immediately as :exc:`StsExchangeError`.

        Args:
            destination: SPIFFE ID of the target agent.
            actor_chain: Current actor chain to embed in the token request.
            human_initiator: Optional human initiator to pass through.

        Returns:
            A populated :class:`_CachedToken`.

        Raises:
            StsExchangeError: On terminal failure.
        """
        svid = await self._get_svid()
        url = self._config.sts_base_url.rstrip("/") + "/v1/sts/token"
        payload: Dict[str, Any] = {
            "svid": svid,
            "agent_id": self._config.agent_id,
            "destination": destination,
            "actor_chain": actor_chain,
        }
        if human_initiator:
            payload["human_initiator"] = human_initiator

        session = await self._get_session()
        last_error: Optional[Exception] = None
        last_status: int = 0
        retry_delays = [1.0, 2.0]
        # Total attempts = 1 initial + max_retries retries
        max_attempts = 1 + self._config.max_retries
        retries_done = 0

        for attempt in range(max_attempts):
            try:
                async with session.post(url, json=payload) as resp:
                    last_status = resp.status
                    try:
                        body: Any = await resp.json(content_type=None)
                    except Exception:
                        body = await resp.text()

                    if resp.status == 200 or resp.status == 201:
                        # Success — build cached token
                        expires_in: int = body.get("expires_in", 300)
                        issued_at: float = body.get("issued_at", time.time())
                        if isinstance(issued_at, str):
                            # ISO-8601 string — fall back to now
                            issued_at = time.time()
                        expires_at = issued_at + expires_in
                        return _CachedToken(
                            access_token=body["access_token"],
                            actor_chain=body.get("actor_chain", actor_chain),
                            expires_at=expires_at,
                        )

                    # 4xx (except 429) → non-retryable
                    if 400 <= resp.status < 500 and resp.status != 429:
                        msg = (
                            body.get("message", str(body))
                            if isinstance(body, dict)
                            else str(body)
                        )
                        raise StsExchangeError(
                            f"STS exchange rejected (HTTP {resp.status}): {msg}",
                            destination=destination,
                            retries_attempted=retries_done,
                            status_code=resp.status,
                        )

                    # 5xx / 429 → retryable
                    msg = (
                        body.get("message", str(body))
                        if isinstance(body, dict)
                        else str(body)
                    )
                    last_error = StsExchangeError(
                        f"STS exchange failed (HTTP {resp.status}): {msg}",
                        destination=destination,
                        retries_attempted=retries_done,
                        status_code=resp.status,
                    )

            except StsExchangeError:
                raise
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_status = 0
                last_error = exc
                logger.warning(
                    "A2A STS exchange attempt %d/%d failed for %s: %s",
                    attempt + 1,
                    max_attempts,
                    destination,
                    exc,
                )

            if attempt < max_attempts - 1:
                delay = retry_delays[min(attempt, len(retry_delays) - 1)]
                logger.debug("Retrying STS exchange in %.1f s…", delay)
                await asyncio.sleep(delay)
                retries_done += 1

        # All attempts exhausted
        raise StsExchangeError(
            f"STS exchange for {destination!r} failed after {retries_done} "
            f"retries: {last_error}",
            destination=destination,
            retries_attempted=retries_done,
            status_code=last_status,
        )

    # ── Token cache ───────────────────────────────────────────────────────────

    def _get_cached_token(self, destination: str) -> Optional[_CachedToken]:
        """
        Return a cached token for *destination* if it is still valid.

        A token is considered valid if it does not expire within the next
        ``token_refresh_before_expiry_seconds`` seconds.

        Args:
            destination: SPIFFE ID of the target agent.

        Returns:
            The cached :class:`_CachedToken`, or ``None`` if missing / expired.
        """
        key = (self._config.agent_id, destination)
        cached = self._token_cache.get(key)
        if cached is None:
            return None
        refresh_margin = self._config.token_refresh_before_expiry_seconds
        if time.time() >= cached.expires_at - refresh_margin:
            # Expired or expiring soon — evict and signal miss
            del self._token_cache[key]
            return None
        return cached

    def _store_cached_token(self, destination: str, token: _CachedToken) -> None:
        """Store *token* in the cache under ``(agent_id, destination)``."""
        key = (self._config.agent_id, destination)
        self._token_cache[key] = token

    def evict_token(self, destination: str) -> None:
        """
        Remove the cached STS token for *destination*, if any.

        The next :meth:`get_token` call for the same destination will trigger a
        fresh STS exchange.  Useful after receiving a 401 from the downstream
        service, indicating the token has been revoked server-side.

        Args:
            destination: SPIFFE ID of the target agent.
        """
        key = (self._config.agent_id, destination)
        self._token_cache.pop(key, None)

    # ── Public token retrieval ────────────────────────────────────────────────

    async def get_token(self, destination: str) -> Tuple[str, List[Dict[str, Any]]]:
        """
        Return a valid bearer token and the current actor chain for *destination*.

        If a non-expired token exists in the cache it is returned immediately.
        Otherwise a fresh STS exchange is performed (with retry).

        The actor chain returned is the *server-side* chain embedded in the STS
        response (which may differ from the input chain if the STS appends the
        current agent to it).

        Args:
            destination: SPIFFE ID of the target agent, e.g.
                ``"spiffe://example.com/eng/analyzer/prod-07"``.

        Returns:
            Tuple of ``(access_token, actor_chain)``.

        Raises:
            StsExchangeError: If the STS service returns an error or is
                unreachable after all retries.
        """
        cached = self._get_cached_token(destination)
        if cached is not None:
            return cached.access_token, cached.actor_chain

        ctx = self.get_context()
        actor_chain: List[Dict[str, Any]] = []
        human_initiator: Optional[str] = None
        if ctx is not None:
            actor_chain = list(ctx.get("actor_chain", []))
            human_initiator = ctx.get("human_initiator")

        token = await self._exchange_token(destination, actor_chain, human_initiator)
        self._store_cached_token(destination, token)
        return token.access_token, token.actor_chain

    # ── Direct call ───────────────────────────────────────────────────────────

    async def call(
        self,
        destination_spiffe_id: str,
        url: str,
        method: str = "POST",
        body: Any = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> aiohttp.ClientResponse:
        """
        Perform an authenticated HTTP call to a downstream agent.

        Automatically:
        - Fetches (or reuses a cached) STS bearer token for the destination.
        - Attaches ``Authorization: Bearer <token>`` and
          ``X-Actor-Chain: <json>`` headers to the request.
        - Propagates any extra headers provided by the caller.

        Args:
            destination_spiffe_id: SPIFFE ID of the target agent.  Used both
                for the STS exchange and logged in error messages.
            url: Full URL of the target endpoint.
            method: HTTP method (default ``"POST"``).
            body: Request body.  Serialized as JSON if not already a string.
            extra_headers: Additional headers to merge into the request.

        Returns:
            The raw :class:`aiohttp.ClientResponse`.  The caller is responsible
            for reading the body and closing the response (use ``async with``).

        Raises:
            StsExchangeError: If the STS exchange fails.
            aiohttp.ClientError: On network-level failures to the destination.
        """
        access_token, actor_chain = await self.get_token(destination_spiffe_id)

        headers: Dict[str, str] = {
            A2A_AUTHORIZATION_HEADER: f"Bearer {access_token}",
            A2A_ACTOR_CHAIN_HEADER: json.dumps(actor_chain),
            "Content-Type": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)

        session = await self._get_session()
        json_body: Any = None
        data_body: Any = None
        if body is not None:
            json_body = body  # aiohttp will serialize to JSON

        resp = await session.request(
            method.upper(),
            url,
            json=json_body,
            headers=headers,
        )
        return resp


# ─── A2AHttpxTransport ────────────────────────────────────────────────────────


if _HTTPX_AVAILABLE:
    class A2AHttpxTransport(_httpx.AsyncBaseTransport):  # type: ignore[misc]
        """
        An httpx AsyncBaseTransport that injects AgentIAM A2A auth headers.

        Wraps another transport (defaults to ``httpx.AsyncHTTPTransport()``) and
        intercepts every outbound request to add:

        - ``Authorization: Bearer <sts-token>``
        - ``X-Actor-Chain: <json-array>``

        Usage::

            import httpx
            from agentiam import A2AClient, A2AHttpxTransport

            transport = A2AHttpxTransport(
                client=a2a_client,
                destination_spiffe_id="spiffe://example.com/eng/worker/prod-01",
            )
            async with httpx.AsyncClient(transport=transport) as http:
                resp = await http.get("https://worker.internal/api/status")
        """

        def __init__(
            self,
            client: A2AClient,
            destination_spiffe_id: str,
            wrapped: Optional[_httpx.AsyncBaseTransport] = None,
        ) -> None:
            """
            Args:
                client: A configured :class:`A2AClient` instance.
                destination_spiffe_id: SPIFFE ID of the service this transport
                    will communicate with.  Used for STS token exchange.
                wrapped: The underlying transport to delegate to after injecting
                    headers.  Defaults to ``httpx.AsyncHTTPTransport()``.
            """
            self._a2a_client = client
            self._destination_spiffe_id = destination_spiffe_id
            self._wrapped = wrapped or _httpx.AsyncHTTPTransport()

        async def handle_async_request(self, request: _httpx.Request) -> _httpx.Response:
            """
            Inject A2A auth headers into *request* then forward to the wrapped
            transport.

            Args:
                request: The outbound httpx Request object.

            Returns:
                The httpx Response from the downstream service.
            """
            access_token, actor_chain = await self._a2a_client.get_token(
                self._destination_spiffe_id
            )
            # httpx Request headers are immutable; we must build new headers.
            new_headers = dict(request.headers)
            new_headers[A2A_AUTHORIZATION_HEADER] = f"Bearer {access_token}"
            new_headers[A2A_ACTOR_CHAIN_HEADER] = json.dumps(actor_chain)

            new_request = _httpx.Request(
                method=request.method,
                url=request.url,
                headers=new_headers,
                content=request.content,
                extensions=request.extensions,
            )
            return await self._wrapped.handle_async_request(new_request)

        async def aclose(self) -> None:
            """Close the underlying wrapped transport."""
            await self._wrapped.aclose()

else:  # pragma: no cover
    class A2AHttpxTransport:  # type: ignore[no-redef]
        """Stub: install httpx to use A2AHttpxTransport."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            raise ImportError(
                "httpx is required to use A2AHttpxTransport. "
                "Install it with: pip install httpx"
            )


# ─── A2AAiohttpMiddleware ─────────────────────────────────────────────────────


class A2AAiohttpMiddleware:
    """
    An aiohttp-based middleware that injects AgentIAM A2A auth headers.

    Wraps an :class:`aiohttp.ClientSession` so that every request made through
    this middleware automatically carries:

    - ``Authorization: Bearer <sts-token>``
    - ``X-Actor-Chain: <json-array>``

    Usage::

        from agentiam import A2AClient, A2AAiohttpMiddleware

        middleware = A2AAiohttpMiddleware(
            client=a2a_client,
            destination_spiffe_id="spiffe://example.com/eng/worker/prod-01",
        )
        async with middleware:
            resp = await middleware.request("GET", "https://worker.internal/status")
            data = await resp.json()

    Alternatively use :meth:`create_session` to obtain a raw
    :class:`aiohttp.ClientSession` with the headers pre-populated (suitable for
    use with libraries that accept a ``session`` argument).
    """

    def __init__(
        self,
        client: A2AClient,
        destination_spiffe_id: str,
    ) -> None:
        """
        Args:
            client: A configured :class:`A2AClient` instance.
            destination_spiffe_id: SPIFFE ID of the service this middleware
                will communicate with.
        """
        self._a2a_client = client
        self._destination_spiffe_id = destination_spiffe_id
        self._session: Optional[aiohttp.ClientSession] = None

    # ── Session lifecycle ─────────────────────────────────────────────────────

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession()
        return self._session

    async def close(self) -> None:
        """Close the underlying aiohttp session."""
        if self._session and not self._session.closed:
            await self._session.close()

    async def __aenter__(self) -> "A2AAiohttpMiddleware":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    # ── Request ───────────────────────────────────────────────────────────────

    async def request(
        self,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> aiohttp.ClientResponse:
        """
        Make an authenticated HTTP request to *url*.

        Auth headers are injected automatically; any ``headers`` provided in
        *kwargs* are merged (caller headers take precedence for non-auth keys,
        but ``Authorization`` and ``X-Actor-Chain`` are always overwritten with
        the STS-issued values).

        Args:
            method: HTTP method string (case-insensitive).
            url: Target URL.
            **kwargs: Additional keyword arguments forwarded verbatim to
                :meth:`aiohttp.ClientSession.request`, e.g. ``json``,
                ``params``, ``timeout``.

        Returns:
            The raw :class:`aiohttp.ClientResponse`.
        """
        access_token, actor_chain = await self._a2a_client.get_token(
            self._destination_spiffe_id
        )
        auth_headers: Dict[str, str] = {
            A2A_AUTHORIZATION_HEADER: f"Bearer {access_token}",
            A2A_ACTOR_CHAIN_HEADER: json.dumps(actor_chain),
        }
        existing_headers: Dict[str, str] = dict(kwargs.pop("headers", {}) or {})
        merged_headers = {**existing_headers, **auth_headers}

        session = await self._get_session()
        return await session.request(method.upper(), url, headers=merged_headers, **kwargs)

    # ── Factory ───────────────────────────────────────────────────────────────

    @classmethod
    async def create_session(
        cls,
        client: A2AClient,
        destination_spiffe_id: str,
    ) -> "A2AAiohttpMiddleware":
        """
        Factory that creates and returns a new :class:`A2AAiohttpMiddleware`.

        Convenience alternative to calling the constructor directly.

        Args:
            client: A configured :class:`A2AClient`.
            destination_spiffe_id: SPIFFE ID of the downstream service.

        Returns:
            A ready-to-use :class:`A2AAiohttpMiddleware`.
        """
        return cls(client=client, destination_spiffe_id=destination_spiffe_id)
