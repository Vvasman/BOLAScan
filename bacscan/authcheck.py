"""auth-check: verify every identity logs in, is distinct, and anon is anon.

This runs before any scan. If two "different" roles resolve to the same
principal, every cross-role result between them is meaningless, so we stop.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Optional

from .auth import jwt_tools
from .auth.base import Identity, Request
from .auth.factory import build_identity
from .config import ScanConfig


@dataclass
class RoleCheck:
    name: str
    is_anon: bool
    logged_in: bool
    principal: Optional[str]
    whoami_status: Optional[int]
    error: Optional[str] = None
    live_status: Optional[int] = None


def _looks_anon(resp) -> bool:
    from .engine.diff import is_denied_body
    return resp.status in (401, 403) or is_denied_body(resp.text)


def _token_of(ident) -> Optional[str]:
    for attr in ("token", "_token"):
        t = getattr(ident.provider, attr, None)
        if t:
            return t
    return None


def _can_refresh(ident) -> bool:
    """True if this identity's provider has a working renewal path configured."""
    return bool(getattr(ident.provider, "refresh_cfg", None))


def _jwt_live(token: str) -> tuple[bool, str]:
    import time
    claims = jwt_tools.decode_claims(token) or {}
    exp = claims.get("exp")
    if isinstance(exp, (int, float)) and exp < time.time():
        return False, f"expired (exp={int(exp)})"
    return True, "unexpired"


def _dig(obj, dotted):
    cur = obj
    for p in dotted.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur


async def _resolve_principal(ident: Identity, target: str) -> tuple[Optional[str], Optional[int]]:
    """JWT/offline hint first, else a whoami probe."""
    hint = ident.provider.principal_hint()
    status = None
    if hint:
        ident.set_principal(hint)
        return hint, status
    if ident.whoami:
        url = ident.whoami if ident.whoami.startswith("http") else target.rstrip("/") + ident.whoami
        try:
            resp = await ident.send(Request("GET", url))
            status = resp.status
            if resp.status == 200:
                principal = None
                try:
                    import json
                    body = json.loads(resp.text)
                    if ident.whoami_marker_json_path:
                        principal = _dig(body, ident.whoami_marker_json_path)
                    if principal is None:
                        # fall back to a stable projection of identity-ish fields
                        for k in ("id", "email", "username", "user", "sub", "data"):
                            if isinstance(body, dict) and k in body:
                                principal = f"{k}:{body[k]}"
                                break
                    if principal is None:
                        principal = f"whoami:{hash(resp.text) & 0xffffffff}"
                except Exception:
                    principal = f"whoami:{hash(resp.text) & 0xffffffff}"
                ident.set_principal(str(principal))
                return str(principal), status
        except Exception:
            return None, None
    return None, status


async def run_auth_check(cfg: ScanConfig, idents: Optional[dict] = None) -> list[RoleCheck]:
    # idents may be shared across phases (so a single-use rotating refresh token is
    # consumed once in-process); when borrowed, the caller owns closing them.
    borrowed = idents is not None
    if idents is None:
        idents = {r.name: build_identity(r, cfg.target, cfg.rate.timeout) for r in cfg.roles}
    checks: list[RoleCheck] = []
    try:
        for role in cfg.roles:
            ident = idents[role.name]
            rc = RoleCheck(name=role.name, is_anon=role.is_anonymous,
                           logged_in=False, principal=None, whoami_status=None)
            try:
                await ident.ensure_ready()
                if role.is_anonymous:
                    rc.logged_in = True  # nothing to log in
                    rc.principal = "<anonymous>"
                    checks.append(rc)
                    continue
                principal, status = await _resolve_principal(ident, cfg.target)
                rc.principal = principal
                rc.whoami_status = status
                # A principal from OFFLINE JWT decode proves nothing about the
                # session being live (an expired token still decodes). Require a
                # live request that succeeds; for whoami that's the 200 we already
                # have, otherwise probe the target.
                token = _token_of(ident)
                if status == 200:
                    rc.logged_in = True
                elif token and jwt_tools.looks_like_jwt(token):
                    # A JWT decodes fine even when expired/revoked (the B2 trap).
                    live, why = _jwt_live(token)
                    rc.principal = rc.principal or principal
                    if live:
                        rc.logged_in = True
                    elif _can_refresh(ident):
                        # Expired access token, but a refresh endpoint is configured:
                        # a live probe auto-refreshes (Identity.send retries on 401),
                        # so prove liveness with a real request instead of rejecting
                        # a session that is actually renewable.
                        probe = ident.whoami if (ident.whoami and ident.whoami.startswith("http")) \
                            else (cfg.target.rstrip("/") + ident.whoami) if ident.whoami \
                            else cfg.target
                        try:
                            resp = await ident.send(Request("GET", probe))
                            rc.live_status = resp.status
                            rc.logged_in = resp.status < 400 and not _looks_anon(resp)
                        except Exception as e:
                            rc.error = rc.error or str(e)
                        if not rc.logged_in:
                            rc.error = rc.error or f"JWT expired and refresh failed: {why}"
                    else:
                        rc.logged_in = False
                        rc.error = rc.error or f"JWT not usable: {why}"
                else:
                    # opaque token / cookie: a live probe is the only signal
                    resp = await ident.send(Request("GET", cfg.target))
                    rc.live_status = resp.status
                    rc.logged_in = resp.status < 400 and not _looks_anon(resp)
                    rc.principal = rc.principal or f"opaque:{role.name}"
                    if resp.status in (401, 403):
                        rc.error = rc.error or (f"credentials rejected (live probe "
                                                f"{resp.status}) — may be expired/invalid")
            except Exception as e:
                rc.error = str(e)
            checks.append(rc)
    finally:
        if not borrowed:
            await asyncio.gather(*(i.aclose() for i in idents.values()))
    return checks


def analyse(checks: list[RoleCheck]) -> tuple[bool, list[str]]:
    """Return (ok, problems)."""
    problems: list[str] = []
    authed = [c for c in checks if not c.is_anon]
    for c in authed:
        if c.error:
            problems.append(f"role '{c.name}' errored: {c.error}")
        elif not c.logged_in:
            problems.append(f"role '{c.name}' does not appear authenticated "
                            f"(whoami status={c.whoami_status})")
    # distinctness among roles that resolved a principal
    seen: dict[str, str] = {}
    for c in authed:
        if c.principal and c.principal not in ("<anonymous>",):
            if c.principal in seen:
                problems.append(f"roles '{seen[c.principal]}' and '{c.name}' resolve to the "
                                f"SAME principal ({c.principal}) — cross-tests meaningless")
            else:
                seen[c.principal] = c.name
    return (len(problems) == 0), problems
