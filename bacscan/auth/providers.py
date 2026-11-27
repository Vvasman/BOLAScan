"""Concrete auth providers for each supported method.

See docs/auth-research.md for the where-it-lives / detect / refresh / strip notes
per method. Every provider subclasses AuthProvider and is responsible for:
  * apply()        — add its auth material to a request
  * apply_cookies()— cookies to seat in the client jar
  * is_expired()   — recognise its own session death
  * refresh()      — re-acquire (login flows / oauth)
  * principal_hint — unique id when derivable offline (JWT sub)
"""
from __future__ import annotations

import importlib
from typing import Any, Optional

import httpx

from . import jwt_tools
from .base import AuthProvider, Request, Response, cookie_domain


class AnonProvider(AuthProvider):
    """No auth at all. Kept as plain AuthProvider type for is_anonymous check."""
    pass


class BearerProvider(AuthProvider):
    """Bearer token in a header (default Authorization). Works for JWT and opaque.

    For JWT we expose the `sub` claim as the principal hint. For opaque tokens
    there are no claims, so identity resolution falls back to a whoami probe.
    """

    def __init__(self, token: str, header: str = "Authorization", prefix: str = "Bearer "):
        self.token = token
        self.header = header
        self.prefix = prefix
        self.auth_header_names = {header}
        self.claims = jwt_tools.decode_claims(token) if token else None

    def apply(self, req: Request) -> Request:
        req.headers[self.header] = f"{self.prefix}{self.token}"
        return req

    def principal_hint(self) -> Optional[str]:
        if self.claims:
            return jwt_tools.principal_from_claims(self.claims)
        return None

    def is_expired(self, resp: Response) -> bool:
        # opaque + JWT both surface 401 on expiry
        return resp.status == 401


class CookieProvider(AuthProvider):
    """Session cookies (PHPSESSID/JSESSIONID/connect.sid/...), optional CSRF.

    If `csrf` is configured, a CSRF token is sourced (from a cookie, a <meta>,
    or a hidden input) and sent in a header (double-submit) or body field.
    Cookie values seat into the client jar via apply_cookies().
    """

    def __init__(self, cookies: dict[str, str], csrf: Any = None,
                 target: Optional[str] = None):
        self.cookies = dict(cookies)
        self.csrf = csrf
        self.target = target
        self._csrf_token: Optional[str] = None
        self._csrf_header: Optional[str] = None
        self._csrf_field: Optional[str] = None
        self.auth_header_names = {"x-xsrf-token", "x-csrf-token", "x-csrftoken"}

    def apply_cookies(self) -> dict[str, str]:
        return self.cookies

    def apply(self, req: Request) -> Request:
        # cookies ride the client jar; just attach CSRF if we have one
        if self._csrf_token and self._csrf_header and req.method.upper() not in ("GET", "HEAD"):
            req.headers[self._csrf_header] = self._csrf_token
        if self._csrf_token and self._csrf_field and req.json is not None:
            req.json.setdefault(self._csrf_field, self._csrf_token)
        return req

    async def ensure(self, client: httpx.AsyncClient) -> None:
        dom = cookie_domain(self.target)
        for k, v in self.cookies.items():
            client.cookies.set(k, v, domain=dom)
        if self.csrf:
            await self._discover_csrf(client)

    async def _discover_csrf(self, client: httpx.AsyncClient) -> None:
        cfg = self.csrf if isinstance(self.csrf, dict) else {}
        # explicit config path
        if cfg.get("source") == "fixed":
            self._csrf_token = cfg.get("value")
            self._csrf_header = cfg.get("header")
            self._csrf_field = cfg.get("field")
            return
        # auto: common double-submit cookie -> header pairs
        pairs = [
            ("XSRF-TOKEN", "X-XSRF-TOKEN"),
            ("csrftoken", "X-CSRFToken"),
            ("csrf_token", "X-CSRF-Token"),
            ("_csrf", "X-CSRF-Token"),
        ]
        for cookie_name, header_name in pairs:
            val = client.cookies.get(cookie_name)
            if val:
                self._csrf_token = val
                self._csrf_header = cfg.get("header") or header_name
                return
        # try fetching target to populate csrf cookie / meta
        if self.target:
            try:
                r = await client.get(self.target)
                for cookie_name, header_name in pairs:
                    val = r.cookies.get(cookie_name) or client.cookies.get(cookie_name)
                    if val:
                        self._csrf_token = val
                        self._csrf_header = cfg.get("header") or header_name
                        return
                # meta tag
                import re
                m = re.search(r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)',
                              r.text, re.I)
                if m:
                    self._csrf_token = m.group(1)
                    self._csrf_header = cfg.get("header") or "X-CSRF-Token"
            except Exception:
                pass

    def is_expired(self, resp: Response) -> bool:
        loc = resp.headers.get("location", "").lower()
        if resp.status in (302, 303) and ("login" in loc or "signin" in loc):
            return True
        return resp.status == 401


class ApiKeyProvider(AuthProvider):
    def __init__(self, name: str, value: str, location: str = "header"):
        self.name = name
        self.value = value
        self.location = location
        self.auth_header_names = {name} if location == "header" else set()

    def apply(self, req: Request) -> Request:
        if self.location == "header":
            req.headers[self.name] = self.value
        return req

    def query_params(self) -> dict[str, str]:
        return {self.name: self.value} if self.location == "query" else {}

    def principal_hint(self) -> Optional[str]:
        return f"apikey:{self.value[:8]}"

    def is_expired(self, resp: Response) -> bool:
        return resp.status == 401


class BasicProvider(AuthProvider):
    def __init__(self, username: str, password: str):
        import base64
        self.username = username
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        self._header = f"Basic {token}"

    def apply(self, req: Request) -> Request:
        req.headers["Authorization"] = self._header
        return req

    def principal_hint(self) -> Optional[str]:
        return f"basic:{self.username}"

    def is_expired(self, resp: Response) -> bool:
        return resp.status == 401


class OAuth2Provider(AuthProvider):
    """Fetches a token via an OAuth2 grant, then behaves like a bearer."""

    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.header = cfg.get("header", "Authorization")
        self.prefix = cfg.get("prefix", "Bearer ")
        self.auth_header_names = {self.header}
        self._token: Optional[str] = None
        self._refresh_token: Optional[str] = cfg.get("refresh_token")
        self.claims: Optional[dict] = None

    async def ensure(self, client: httpx.AsyncClient) -> None:
        if self._token is None:
            await self._fetch(client)

    async def _fetch(self, client: httpx.AsyncClient, use_refresh: bool = False) -> bool:
        grant = "refresh_token" if use_refresh else self.cfg.get("grant", "password")
        data = {"grant_type": grant}
        for k in ("client_id", "client_secret", "scope"):
            if self.cfg.get(k):
                data[k] = self.cfg[k]
        if grant == "password":
            data["username"] = self.cfg.get("username", "")
            data["password"] = self.cfg.get("password", "")
        elif grant == "refresh_token":
            if not self._refresh_token:
                return False
            data["refresh_token"] = self._refresh_token
        try:
            r = await client.post(self.cfg["token_url"], data=data)
            if r.status_code >= 400:
                return False
            body = r.json()
            self._token = body.get("access_token")
            self._refresh_token = body.get("refresh_token", self._refresh_token)
            self.claims = jwt_tools.decode_claims(self._token) if self._token else None
            return self._token is not None
        except Exception:
            return False

    def apply(self, req: Request) -> Request:
        if self._token:
            req.headers[self.header] = f"{self.prefix}{self._token}"
        return req

    def principal_hint(self) -> Optional[str]:
        if self.claims:
            return jwt_tools.principal_from_claims(self.claims)
        return None

    def is_expired(self, resp: Response) -> bool:
        return resp.status == 401

    async def refresh(self, client: httpx.AsyncClient) -> bool:
        if await self._fetch(client, use_refresh=True):
            return True
        return await self._fetch(client, use_refresh=False)


class LoginFlowProvider(AuthProvider):
    """Scripted login that yields a token and/or a session cookie.

    kind=json/form POSTs creds; a token may be extracted from the response body
    via a dotted json path. kind=browser is handled by the browser crawler (it
    needs Playwright); here we support json/form directly.
    """

    def __init__(self, cfg: dict[str, Any], target: Optional[str] = None):
        self.cfg = cfg
        self.target = target
        self.header = cfg.get("token_header", "Authorization")
        self.prefix = cfg.get("token_prefix", "Bearer ")
        self.auth_header_names = {self.header}
        self._token: Optional[str] = None
        self.claims: Optional[dict] = None

    async def ensure(self, client: httpx.AsyncClient) -> None:
        if self._token is None and self.cfg.get("kind") in ("json", "form"):
            await self._login(client)

    async def _login(self, client: httpx.AsyncClient) -> bool:
        url = self.cfg.get("url")
        if not url:
            return False
        if url.startswith("/") and self.target:
            url = self.target.rstrip("/") + url
        try:
            if self.cfg.get("kind") == "form":
                r = await client.post(url, data=self.cfg.get("payload", {}))
            else:
                r = await client.post(url, json=self.cfg.get("payload", {}))
            if r.status_code >= 400:
                return False
            path = self.cfg.get("token_json_path")
            if path:
                self._token = _dig(r.json(), path)
                self.claims = jwt_tools.decode_claims(self._token) if self._token else None
            # session cookies (if any) are already in client.cookies now
            return True
        except Exception:
            return False

    def apply(self, req: Request) -> Request:
        if self._token:
            req.headers[self.header] = f"{self.prefix}{self._token}"
        return req

    def principal_hint(self) -> Optional[str]:
        if self.claims:
            return jwt_tools.principal_from_claims(self.claims)
        return None

    def is_expired(self, resp: Response) -> bool:
        return resp.status == 401

    async def refresh(self, client: httpx.AsyncClient) -> bool:
        self._token = None
        return await self._login(client)


class SignerProvider(AuthProvider):
    """Delegates request signing to a user-supplied `module:function`."""

    def __init__(self, signer: str, params: dict[str, Any]):
        mod_name, fn_name = signer.split(":")
        self._fn = getattr(importlib.import_module(mod_name), fn_name)
        self.params = params

    def apply(self, req: Request) -> Request:
        return self._fn(req, **self.params)


def _dig(obj: Any, dotted: str) -> Optional[Any]:
    cur = obj
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur
