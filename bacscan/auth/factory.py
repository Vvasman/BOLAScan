"""Build an Identity from a Role config block."""
from __future__ import annotations

from ..config import Role
from .base import AuthProvider, Identity
from .providers import (
    AnonProvider, ApiKeyProvider, BasicProvider, BearerProvider,
    CookieProvider, LoginFlowProvider, OAuth2Provider, SignerProvider,
)


def build_provider(role: Role, target: str) -> AuthProvider:
    a = role.auth
    if a is None:
        return AnonProvider()
    t = a.type
    if t == "bearer":
        refresh = a.refresh.model_dump() if getattr(a, "refresh", None) else None
        return BearerProvider(a.token or "", a.header, a.prefix,
                              refresh=refresh, target=target)
    if t == "cookie":
        csrf = a.csrf
        csrf_arg = csrf if csrf not in (False, None) else None
        if csrf_arg is True:
            csrf_arg = {}
        elif hasattr(csrf_arg, "model_dump"):
            csrf_arg = csrf_arg.model_dump()
        return CookieProvider(a.cookies, csrf_arg, target=target)
    if t == "apikey":
        return ApiKeyProvider(a.name, a.value, a.location)
    if t == "basic":
        return BasicProvider(a.username, a.password)
    if t == "oauth2":
        return OAuth2Provider(a.model_dump())
    if t == "login_flow":
        return LoginFlowProvider(a.model_dump(), target=target)
    if t == "signer":
        return SignerProvider(a.signer, a.params)
    raise ValueError(f"unknown auth type: {t}")


def build_identity(role: Role, target: str, timeout: float = 15.0) -> Identity:
    provider = build_provider(role, target)
    return Identity(
        name=role.name, level=role.level, tenant=role.tenant, provider=provider,
        timeout=timeout, whoami=role.whoami,
        whoami_marker_json_path=role.whoami_marker_json_path,
        target=target,
    )
