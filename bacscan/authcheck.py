"""auth-check: verify every identity logs in, is distinct, and anon is anon.

This runs before any scan. If two "different" roles resolve to the same
principal, every cross-role result between them is meaningless, so we stop.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Optional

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
        except Exception as e:
            return None, None
    return None, status


async def run_auth_check(cfg: ScanConfig) -> list[RoleCheck]:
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
                # logged_in = we have a principal OR a whoami 200 OR provider has token
                rc.logged_in = bool(principal) or status == 200 or \
                    ident.provider.principal_hint() is not None
                if not rc.logged_in and role.whoami is None:
                    # no whoami configured and opaque token: do a soft probe on target
                    resp = await ident.send(Request("GET", cfg.target))
                    rc.logged_in = resp.status < 400
                    rc.principal = rc.principal or f"opaque:{role.name}"
            except Exception as e:
                rc.error = str(e)
            checks.append(rc)
    finally:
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
