"""Auth abstractions: Request, AuthProvider, Identity.

The single most important contract here is identity isolation. When we replay a
captured request as a *different* role, we must strip EVERY trace of the original
identity before applying the new one — a leftover Cookie or Authorization header
is the classic Autorize false-negative (the request still succeeds as the old
user, so the tool concludes "no access control issue").

Design:
  * A captured request is reduced to its *safe* parts (method, url, body, and
    non-auth headers like Content-Type). Auth headers/cookies are never carried.
  * Each Identity owns its own httpx.AsyncClient (separate cookie jar) and applies
    its own auth fresh at send time.
  * Providers know how to produce auth material, detect expiry, re-login, and
    expose a principal hint (e.g. JWT `sub`) for the distinctness check.
"""
from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

# Header names that carry identity and MUST be stripped when swapping roles.
AUTH_HEADERS = {
    "authorization", "cookie", "x-api-key", "x-apikey", "apikey",
    "x-auth-token", "x-access-token", "x-xsrf-token", "x-csrf-token",
    "x-csrftoken", "authentication", "proxy-authorization",
}


def cookie_domain(target: Optional[str]) -> str:
    """Cookie domain that scopes a configured cookie to the target host only.

    A cookie set with no domain is sent by httpx to EVERY host (CDNs, analytics),
    which leaks the session. Python's cookiejar treats a dotless host such as
    `localhost` as `localhost.local`, so that form is used for dotless names.
    """
    host = (urlparse(target).hostname or "") if target else ""
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    return host if "." in host else host + ".local"


@dataclass
class Request:
    """A target request, independent of any identity."""
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    json: Optional[Any] = None  # parsed body if JSON

    def safe_headers(self, extra_auth_names: set[str] = frozenset()) -> dict[str, str]:
        """Headers with all identity-bearing ones removed."""
        drop = AUTH_HEADERS | {n.lower() for n in extra_auth_names}
        return {k: v for k, v in self.headers.items() if k.lower() not in drop}

    def clone(self) -> "Request":
        return Request(self.method, self.url, dict(self.headers), self.body, self.json)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    text: str
    content_type: str
    elapsed_ms: int


class AuthProvider:
    """Base provider. Subclasses supply auth material and expiry detection.

    `auth_header_names` lets a provider declare extra custom headers it uses, so
    stripping covers them too (e.g. a custom `X-Session`).
    """

    auth_header_names: set[str] = set()
    # True if this provider can mint a fresh credential mid-scan (refresh endpoint,
    # oauth refresh, or re-login). Gates proactive renewal so a static credential
    # with no renewal path is never paused for a refresh it cannot perform.
    can_refresh: bool = False

    # True once the server has definitively refused our renewal credential
    refresh_refused: bool = False

    def worth_refreshing(self) -> bool:
        """After a 401: could renewing plausibly help? Providers whose renewal
        credential is single-use override this, since a 401 is often just a deny."""
        return True

    async def ensure(self, client: httpx.AsyncClient) -> None:
        """Acquire auth if not yet present (login flows / oauth). Idempotent."""
        return None

    def apply(self, req: Request) -> Request:
        """Return a copy of req with this identity's auth applied."""
        return req

    def apply_cookies(self) -> dict[str, str]:
        """Cookies to set on the client jar for this identity."""
        return {}

    def query_params(self) -> dict[str, str]:
        return {}

    def is_expired(self, resp: Response) -> bool:
        """Heuristic: did this response indicate our session died?"""
        if resp.status in (401, 403):
            return resp.status == 401  # 403 may be legit authz, don't re-login
        loc = resp.headers.get("location", "").lower()
        if resp.status in (302, 303) and ("login" in loc or "signin" in loc):
            return True
        return False

    async def refresh(self, client: httpx.AsyncClient) -> bool:
        """Re-acquire auth after expiry. Return True if re-authenticated."""
        return False

    def principal_hint(self) -> Optional[str]:
        """Unique principal id if derivable without a request (e.g. JWT sub)."""
        return None


class Identity:
    """A role bound to an auth provider and its own HTTP client."""

    def __init__(self, name: str, level: int, tenant: Optional[str],
                 provider: AuthProvider, timeout: float = 15.0,
                 whoami: Optional[str] = None,
                 whoami_marker_json_path: Optional[str] = None,
                 target: Optional[str] = None):
        self.name = name
        self.target = target
        self.level = level
        self.tenant = tenant
        self.provider = provider
        self.whoami = whoami
        self.whoami_marker_json_path = whoami_marker_json_path
        self._principal: Optional[str] = None
        limits = httpx.Limits(max_connections=10, max_keepalive_connections=5)
        self.client = httpx.AsyncClient(
            timeout=timeout, follow_redirects=False, limits=limits, http2=True,
            verify=False,  # staging/self-signed is common; scope gate guards origin
        )
        self._lock = asyncio.Lock()
        self._ready = False

    @property
    def is_anonymous(self) -> bool:
        return isinstance(self.provider, AuthProvider) and type(self.provider) is AuthProvider

    async def ensure_ready(self) -> None:
        async with self._lock:
            if self._ready:
                return
            await self.provider.ensure(self.client)
            dom = cookie_domain(self.target)
            for k, v in self.provider.apply_cookies().items():
                self.client.cookies.set(k, v, domain=dom)
            self._ready = True

    def prepare(self, req: Request) -> Request:
        """Strip foreign identity, apply ours. Returns a ready-to-send Request."""
        base = req.clone()
        base.headers = req.safe_headers(self.provider.auth_header_names)
        return self.provider.apply(base)

    async def send(self, req: Request, allow_relogin: bool = True) -> Response:
        await self.ensure_ready()
        prepared = self.prepare(req)
        resp = await self._raw_send(prepared)
        if allow_relogin and self.provider.is_expired(resp) \
                and not self.is_anonymous and self.provider.worth_refreshing():
            if await self.provider.refresh(self.client):
                self._ready = False
                await self.ensure_ready()
                prepared = self.prepare(req)
                resp = await self._raw_send(prepared)
        return resp

    async def send_variant(self, req: Request, extra_headers: dict[str, str] = None,
                           token_transform=None) -> Response:
        """Send with this identity's auth, then optional header overrides and a
        JWT token transform (for tamper probes). No relogin retry (tamper intent)."""
        await self.ensure_ready()
        prepared = self.prepare(req)
        if extra_headers:
            prepared.headers.update(extra_headers)
        if token_transform is not None:
            auth = prepared.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                tok = auth.split(" ", 1)[1]
                new = token_transform(tok)
                if new:
                    prepared.headers["Authorization"] = f"Bearer {new}"
        return await self._raw_send(prepared)

    async def _raw_send(self, req: Request) -> Response:
        import time
        params = self.provider.query_params() or None
        kwargs: dict[str, Any] = {"headers": req.headers}
        if params:
            kwargs["params"] = params
        if req.json is not None:
            kwargs["json"] = req.json
        elif req.body is not None:
            kwargs["content"] = req.body
        t0 = time.monotonic()
        r = await self.client.request(req.method, req.url, **kwargs)
        dt = int((time.monotonic() - t0) * 1000)
        return Response(r.status_code, dict(r.headers),
                        r.text, r.headers.get("content-type", ""), dt)

    async def principal(self) -> Optional[str]:
        """Resolve a unique principal id for the distinctness check.

        Prefers a provider hint (JWT sub). Falls back to a whoami probe.
        """
        if self._principal:
            return self._principal
        hint = self.provider.principal_hint()
        if hint:
            self._principal = hint
            return hint
        if self.whoami:
            from urllib.parse import urljoin
            # whoami may be a path; caller resolves against target
            self._principal = None  # resolved by auth-check with full url
        return self._principal

    def set_principal(self, p: Optional[str]) -> None:
        self._principal = p

    async def aclose(self) -> None:
        await self.client.aclose()
