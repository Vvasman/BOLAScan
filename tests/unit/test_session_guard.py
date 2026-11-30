"""Regression tests for SessionGuard renewal — the refresh-storm fix.

A short-lived token renewed by a rate-limited, rotating refresh endpoint must be
(1) renewed PROACTIVELY exactly once per expiry window (not re-refreshed by every
concurrent in-flight request), and (2) after a failed refresh the identity must be
PAUSED for a cooldown instead of firing more requests that 401 and re-trigger the
refresh, which exhausts the refresh endpoint's own limit and voids the scan.
"""
from __future__ import annotations

import asyncio
import time

import jwt as pyjwt

from bacscan.auth.base import Response
from bacscan.engine.session import SessionGuard


class _Scope:
    def allowed(self, method, url):
        return True, ""


class _Limiter:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


def _jwt(exp_in):
    return pyjwt.encode({"sub": "u", "exp": int(time.time()) + exp_in}, "s",
                        algorithm="HS256")


class _Prov:
    can_refresh = True

    def __init__(self, exp_in, refresh_ok=True):
        self.token = _jwt(exp_in)
        self.refresh_calls = 0
        self.refresh_ok = refresh_ok

    async def refresh(self, client):
        self.refresh_calls += 1
        if self.refresh_ok:
            self.token = _jwt(900)      # renewed: far from expiry
            return True
        return False

    def is_expired(self, resp):
        return resp.status == 401


class _Ident:
    is_anonymous = False

    def __init__(self, prov):
        self.name = "r"
        self.provider = prov
        self.client = None
        self._ready = True
        self.sends = 0

    async def ensure_ready(self):
        self._ready = True

    async def send_variant(self, req, extra_headers=None, transform=None):
        self.sends += 1
        return Response(200, {}, "ok", "text/plain", 1)


def _guard():
    return SessionGuard(store=None, scope=_Scope(), limiter=_Limiter(), health_urls={})


def test_proactive_renew_is_deduped_under_concurrency():
    prov = _Prov(exp_in=10)             # within the 30s expiry window
    ident = _Ident(prov)
    guard = _guard()

    async def go():
        # ten concurrent renews on the same expiring token
        await asyncio.gather(*(guard.renew(ident) for _ in range(10)))

    asyncio.run(go())
    assert prov.refresh_calls == 1       # exactly one refresh, not ten
    assert ident.name not in guard._dead_until


def test_failed_refresh_pauses_identity_instead_of_storming():
    prov = _Prov(exp_in=-5, refresh_ok=False)   # already expired, refresh fails
    ident = _Ident(prov)
    guard = _guard()

    async def go():
        assert await guard.revive(ident) is False       # refresh failed
        assert ident.name in guard._dead_until          # paused
        # while paused, sends short-circuit WITHOUT hitting the network
        before = ident.sends
        for _ in range(50):
            assert await guard.send(ident, "GET", "http://x/", None) is None
        assert ident.sends == before                    # no requests fired
        assert prov.refresh_calls == 1                  # and no refresh storm

    asyncio.run(go())


def test_429_health_probe_is_not_treated_as_dead():
    # A throttled health probe (429) must NOT read as a dead session — otherwise the
    # guard tries to re-login, that login is itself throttled, and the identity gets
    # wrongly paused, collapsing coverage under rate limiting.
    prov = _Prov(exp_in=900)
    ident = _Ident(prov)

    async def throttled(req, extra_headers=None, transform=None):
        ident.sends += 1
        return Response(429, {}, "slow down", "text/plain", 1)

    ident.send_variant = throttled
    guard = SessionGuard(None, _Scope(), _Limiter(), {"r": "http://x/health"})

    async def go():
        assert await guard.healthy(ident, force=True) is True

    asyncio.run(go())


def test_expiring_non_refreshable_identity_is_not_paused():
    # A static credential (no refresh path) whose token is within the expiry window
    # must keep sending until it actually 401s — never proactively paused, and
    # renew() must not even be attempted (nothing to renew).
    prov = _Prov(exp_in=5, refresh_ok=False)
    prov.can_refresh = False
    ident = _Ident(prov)
    guard = _guard()

    async def go():
        resp = await guard.send(ident, "GET", "http://x/", None)
        assert resp is not None and resp.status == 200
        assert prov.refresh_calls == 0           # never tried to refresh
        assert ident.name not in guard._dead_until

    asyncio.run(go())


def test_cooldown_elapsed_allows_retry():
    prov = _Prov(exp_in=-5, refresh_ok=False)
    ident = _Ident(prov)
    guard = _guard()

    async def go():
        await guard.revive(ident)
        guard._dead_until[ident.name] = time.monotonic() - 1   # cooldown already over
        prov.refresh_ok = True
        # now a send is allowed through again (cooldown cleared); token is expired
        # so the reactive path revives it and the request succeeds
        resp = await guard.send(ident, "GET", "http://x/", None)
        assert resp is not None and resp.status == 200

    asyncio.run(go())


def test_failing_proactive_renew_is_not_retried_on_every_send():
    prov = _Prov(exp_in=10, refresh_ok=False)
    ident = _Ident(prov)
    guard = _guard()

    async def go():
        for _ in range(50):
            assert (await guard.send(ident, "GET", "http://x/", None)).status == 200

    asyncio.run(go())
    assert prov.refresh_calls == 1 and ident.sends == 50
