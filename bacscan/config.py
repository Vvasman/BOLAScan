"""Pydantic models for scan.yaml — the scanner's configuration.

A scan config declares the target, the in-scope origins + deny rules, rate limits,
and the set of identities (roles) to cross-test. Each role carries a *level*
(vertical privilege axis) and an optional *tenant/owner* tag (horizontal axis).
An anonymous identity (no auth) is modelled as a role with no `auth` block.
"""
from __future__ import annotations

import os
from typing import Any, Literal, Optional, Union

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator


# --------------------------------------------------------------------------- #
# Auth blocks — one per supported method. `type` is the discriminator.
# Each maps to a provider in bacscan.auth. See docs/auth-research.md.
# --------------------------------------------------------------------------- #
class TokenRefresh(BaseModel):
    """Renew a short-lived bearer access token via a refresh endpoint.

    Common in SPA+API deployments: a short-lived access token (sent as a bearer
    header) is renewed by calling a refresh endpoint that authenticates via an
    (often httpOnly) refresh cookie and returns a fresh access token in its JSON
    body. If the server rotates the refresh cookie on each use (single-use
    refresh tokens), the new value is read from the response's Set-Cookie and
    carried into the next refresh, so a long scan keeps renewing. Without this, a
    token that expires mid-scan turns every later request into a 401 and silently
    voids findings — the worst failure mode for an access-control scanner.
    """
    url: str                                # refresh endpoint (absolute or path)
    method: str = "POST"
    cookies: dict[str, str] = Field(default_factory=dict)  # initial refresh cookie(s)
    body: dict[str, Any] = Field(default_factory=dict)     # optional JSON body
    token_json_path: Optional[str] = None   # dotted path to the new token in the body
    # where rotated tokens are kept between commands; load_config defaults this to
    # "<config>.session.json"
    state_file: Optional[str] = None


class BearerAuth(BaseModel):
    type: Literal["bearer"] = "bearer"
    token: Optional[str] = None            # static token (JWT or opaque)
    header: str = "Authorization"          # header name to carry it
    prefix: str = "Bearer "                # value prefix ("" for raw)
    # if token is dynamic, a login_flow can populate it instead
    refresh: Optional[TokenRefresh] = None  # renew the token mid-scan (cookie/body)


class CookieAuth(BaseModel):
    type: Literal["cookie"] = "cookie"
    cookies: dict[str, str] = Field(default_factory=dict)  # e.g. {PHPSESSID: "..."}
    csrf: Union[bool, "CsrfConfig"] = False                # True = auto-detect


class CsrfConfig(BaseModel):
    # How to source and place a CSRF token. `auto` tries the common patterns.
    source: Literal["cookie", "meta", "hidden_input", "fixed"] = "cookie"
    source_name: Optional[str] = None      # cookie/field/meta name to read from
    header: Optional[str] = None           # header to send it in (double-submit)
    field: Optional[str] = None            # body field to send it in (form)
    value: Optional[str] = None            # for source=fixed


class ApiKeyAuth(BaseModel):
    type: Literal["apikey"] = "apikey"
    location: Literal["header", "query"] = "header"
    name: str = "X-API-Key"
    value: str


class BasicAuth(BaseModel):
    type: Literal["basic"] = "basic"
    username: str
    password: str


class OAuth2Auth(BaseModel):
    type: Literal["oauth2"] = "oauth2"
    grant: Literal["password", "client_credentials", "refresh_token"] = "password"
    token_url: str
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    scope: Optional[str] = None
    refresh_token: Optional[str] = None
    header: str = "Authorization"
    prefix: str = "Bearer "


class LoginFlowAuth(BaseModel):
    """Scripted login that yields a session (cookies) and/or a token.

    `kind=json` POSTs json creds to `url`; `kind=form` posts urlencoded.
    `token_json_path` extracts a bearer token from the response body.
    `kind=browser` drives Playwright (for JS-heavy login) — recipe is a list
    of {action,selector,value} steps.
    """
    type: Literal["login_flow"] = "login_flow"
    kind: Literal["json", "form", "browser"] = "json"
    url: Optional[str] = None
    payload: dict[str, Any] = Field(default_factory=dict)
    token_json_path: Optional[str] = None          # e.g. "authentication.token"
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    steps: list[dict[str, Any]] = Field(default_factory=list)  # browser recipe


class SignerAuth(BaseModel):
    """HMAC / request-signing hook. `signer` = 'module:function'.

    The function receives the prepared request dict and returns it signed.
    No built-in HMAC scheme — this is the escape hatch for custom signing.
    """
    type: Literal["signer"] = "signer"
    signer: str
    params: dict[str, Any] = Field(default_factory=dict)


AuthConfig = Union[
    BearerAuth, CookieAuth, ApiKeyAuth, BasicAuth, OAuth2Auth, LoginFlowAuth, SignerAuth
]


# --------------------------------------------------------------------------- #
# Roles / identities
# --------------------------------------------------------------------------- #
class Role(BaseModel):
    name: str
    level: int = 0                         # vertical privilege (higher = more)
    tenant: Optional[str] = None           # horizontal scope / owner tag
    auth: Optional[AuthConfig] = Field(default=None, discriminator="type")
    whoami: Optional[str] = None           # path to confirm identity (opaque tokens)
    whoami_marker_json_path: Optional[str] = None  # field that uniquely IDs principal
    # re-login recipe reused on expiry; defaults to `auth` if it's a login_flow
    relogin: Optional[LoginFlowAuth] = None

    @property
    def is_anonymous(self) -> bool:
        return self.auth is None


# --------------------------------------------------------------------------- #
# Scope / rate / mutations
# --------------------------------------------------------------------------- #
class ScopeConfig(BaseModel):
    origins: list[str] = Field(default_factory=list)
    # deny entries: "PATH", "METHOD PATH", or globs. Matched case-insensitively.
    deny: list[str] = Field(
        default_factory=lambda: [
            "*/logout*", "*/signout*", "*change-password*",
            "*/delete-account*", "DELETE */users/*",
        ]
    )

    @field_validator("origins")
    @classmethod
    def _strip_slash(cls, v: list[str]) -> list[str]:
        return [o.rstrip("/") for o in v]


class RateConfig(BaseModel):
    rps: float = 5.0
    concurrency: int = 4
    timeout: float = 15.0


class MutationConfig(BaseModel):
    enabled: bool = False                  # CLI --allow-mutations overrides to True
    # optional hints: endpoints that create a canary object we can safely attack
    canary_create: list[str] = Field(default_factory=list)


class DiscoveryConfig(BaseModel):
    use_browser: bool = True               # Playwright crawl
    crawl_depth: int = 3                   # page budget = crawl_depth * 8 unless set below
    crawl_max_pages: Optional[int] = None  # per role
    crawl_max_seconds: float = 180.0       # per role
    crawl_clicks_per_page: int = 20
    # where the browser starts, if the web UI is on a different origin than the API
    # `target` (that origin must also be listed in scope.origins)
    crawl_urls: list[str] = Field(default_factory=list)
    use_katana: bool = False               # shell out to katana if installed
    openapi_paths: list[str] = Field(
        default_factory=lambda: [
            "/swagger.json", "/openapi.json", "/api-docs", "/v3/api-docs",
            "/swagger/v1/swagger.json", "/api/swagger.json",
        ]
    )
    har_files: list[str] = Field(default_factory=list)
    postman_files: list[str] = Field(default_factory=list)
    # pre-mapped surface from ReconSpider/katana/gau/waybackurls/hakrawler/gospider/Burp/ZAP
    import_files: list[str] = Field(default_factory=list)
    graphql_paths: list[str] = Field(default_factory=lambda: ["/graphql", "/api/graphql"])
    seed_paths: list[str] = Field(default_factory=list)  # extra URLs to seed the crawl
    # endpoint signatures (globs) that are POST-but-read-only (search/report),
    # so they're tested in read-only mode instead of routed to the canary engine
    read_only_posts: list[str] = Field(default_factory=list)


class ScanConfig(BaseModel):
    target: str
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    rate: RateConfig = Field(default_factory=RateConfig)
    roles: list[Role]
    mutations: MutationConfig = Field(default_factory=MutationConfig)
    discovery: DiscoveryConfig = Field(default_factory=DiscoveryConfig)

    @field_validator("target")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.rstrip("/")

    @model_validator(mode="after")
    def _check(self) -> "ScanConfig":
        names = [r.name for r in self.roles]
        if len(names) != len(set(names)):
            raise ValueError("role names must be unique")
        if not self.scope.origins:
            self.scope.origins = [self.target]
        return self

    # Convenience accessors ------------------------------------------------- #
    @property
    def anon_role(self) -> Optional[Role]:
        return next((r for r in self.roles if r.is_anonymous), None)

    def authed_roles(self) -> list[Role]:
        return [r for r in self.roles if not r.is_anonymous]

    def attack_pairs(self) -> list[tuple[Role, Role]]:
        """Ordered (attacker, victim) pairs worth testing.

        Vertical: attacker.level <= victim.level (low reaching high).
        Horizontal: peers (equal level) in both directions, esp. cross-tenant.
        Anonymous attacks every authed role. Self-pairs excluded.
        """
        pairs: list[tuple[Role, Role]] = []
        for atk in self.roles:
            for vic in self.roles:
                if atk.name == vic.name or vic.is_anonymous:
                    continue  # nothing privileged to steal from anon
                cross_tenant = (atk.tenant and vic.tenant and atk.tenant != vic.tenant)
                # vertical (low reaching high/equal) OR any cross-tenant pair,
                # including a tenant-A admin reaching tenant-B (missed before).
                if atk.level <= vic.level or cross_tenant:
                    pairs.append((atk, vic))
        return pairs


# Needed because CookieAuth references CsrfConfig defined after it.
CookieAuth.model_rebuild()


def load_config(path: str) -> ScanConfig:
    with open(path, "r") as fh:
        raw = yaml.safe_load(fh)
    cfg = ScanConfig.model_validate(raw)
    for role in cfg.roles:
        refresh = getattr(role.auth, "refresh", None)
        if isinstance(refresh, TokenRefresh) and refresh.state_file is None:
            refresh.state_file = os.path.abspath(path) + ".session.json"
    return cfg
