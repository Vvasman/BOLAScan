"""SessionGuard — the one sender every test-phase request goes through.

The scanner's verdicts are only as good as its sessions. If a token expires
mid-scan, every later request is a 401, every candidate is graded "rejected", and
the report reads clean: the worst possible failure for a security tool. So:

  * Liveness: after a 401 (and periodically), probe the identity's health URL —
    a request that identity is known to get 2xx on while anon is denied. If the
    probe fails the session is dead: refresh (re-login / oauth refresh) and retry
    the original request. If the probe passes, the 401 was a legitimate deny.
  * Proactive refresh: a JWT within 30s of `exp` is refreshed before sending.
  * Rate limiting: 429 honours Retry-After with capped backoff and retries.
  * Accounting: every request ends in exactly one outcome per identity —
    ok | out_of_scope | transport_error | rate_limited | server_error | auth_lost —
    persisted so the report can show a degraded scan instead of a clean one.

Tamper probes (a transformed token) never trigger a refresh: their 401 is the
expected, correct server behaviour.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

from ..auth import jwt_tools
from ..auth.base import Identity, Request, Response
from ..scope import RateLimiter, Scope

HEALTH_TTL_S = 5.0          # trust a passing health probe for this long
PERIODIC_EVERY = 150        # proactive health check every N requests per identity
MAX_429_RETRIES = 3
MAX_BACKOFF_S = 30.0


def current_token(ident: Identity) -> Optional[str]:
    p = ident.provider
    for attr in ("token", "_token"):
        t = getattr(p, attr, None)
        if t:
            return t
    return None


class SessionGuard:
    def __init__(self, store, scope: Scope, limiter: RateLimiter,
                 health_urls: dict[str, str]):
        self.store = store
        self.scope = scope
        self.limiter = limiter
        self.health_urls = health_urls          # role -> URL proving that session is live
        self._health_ok_at: dict[str, float] = {}
        self._count: dict[str, int] = {}
        self.dead: set[str] = set()             # identities we could not revive
        self._locks: dict[str, asyncio.Lock] = {}

    # -- accounting ---------------------------------------------------------- #
    def _outcome(self, role: str, outcome: str) -> None:
        if self.store is not None:
            self.store.count_outcome(role, outcome)

    # -- liveness ------------------------------------------------------------ #
    async def _raw(self, ident: Identity, req: Request, extra_headers=None,
                   transform=None) -> Response:
        async with self.limiter:
            return await ident.send_variant(req, extra_headers, transform)

    async def healthy(self, ident: Identity, force: bool = False) -> Optional[bool]:
        """True/False if a health URL is known for this identity, else None."""
        url = self.health_urls.get(ident.name)
        if not url or ident.is_anonymous:
            return None
        now = time.monotonic()
        if not force and now - self._health_ok_at.get(ident.name, 0) < HEALTH_TTL_S:
            return True
        try:
            r = await self._raw(ident, Request("GET", url))
        except Exception:
            return False
        ok = 200 <= r.status < 300
        if ok:
            self._health_ok_at[ident.name] = now
        return ok

    async def revive(self, ident: Identity) -> bool:
        """Refresh a dead session. Serialised per identity so a burst of 401s
        triggers ONE re-login, not one per request (which can lock accounts)."""
        lock = self._locks.setdefault(ident.name, asyncio.Lock())
        async with lock:
            if await self.healthy(ident, force=True):
                return True       # someone else already revived it
            try:
                if await ident.provider.refresh(ident.client):
                    ident._ready = False
                    await ident.ensure_ready()
                    if self.store is not None:
                        tok = current_token(ident)
                        if tok:
                            self.store.set_meta(f"token:{ident.name}", tok)
                    if await self.healthy(ident, force=True) is not False:
                        self._outcome(ident.name, "refreshed")
                        return True
            except Exception:
                pass
            self.dead.add(ident.name)
            self._outcome(ident.name, "auth_lost")
            if self.store is not None:
                self.store.set_meta("degraded", "1")
            return False

    def _expiring(self, ident: Identity) -> bool:
        tok = current_token(ident)
        claims = jwt_tools.decode_claims(tok) if tok else None
        exp = (claims or {}).get("exp")
        return isinstance(exp, (int, float)) and exp - time.time() < 30

    # -- the sender ---------------------------------------------------------- #
    async def send(self, ident: Identity, method: str, url: str, body: Any,
                   extra_headers: Optional[dict] = None, transform=None) -> Optional[Response]:
        ok, _ = self.scope.allowed(method, url)
        if not ok:
            self._outcome(ident.name, "out_of_scope")
            return None
        req = Request(method, url)
        if isinstance(body, (dict, list)):
            req.json = body
        elif isinstance(body, str):
            req.body = body

        n = self._count[ident.name] = self._count.get(ident.name, 0) + 1
        tampering = transform is not None
        if not ident.is_anonymous and not tampering:
            if self._expiring(ident) or (n % PERIODIC_EVERY == 0
                                         and await self.healthy(ident, force=True) is False):
                await self.revive(ident)

        resp: Optional[Response] = None
        for attempt in range(MAX_429_RETRIES + 1):
            try:
                resp = await self._raw(ident, req, extra_headers, transform)
            except Exception:
                if attempt == 0:
                    await asyncio.sleep(0.5)
                    continue
                self._outcome(ident.name, "transport_error")
                return None
            if resp.status == 429 and attempt < MAX_429_RETRIES:
                await asyncio.sleep(_retry_after(resp, attempt))
                continue
            break
        if resp is None:
            return None

        # a 401 is either a legitimate deny or a dead session — find out which
        if (resp.status == 401 or ident.provider.is_expired(resp)) and \
                not ident.is_anonymous and not tampering:
            alive = await self.healthy(ident)
            if alive is False and await self.revive(ident):
                try:
                    resp = await self._raw(ident, req, extra_headers, transform)
                except Exception:
                    self._outcome(ident.name, "transport_error")
                    return None

        if resp.status == 429:
            self._outcome(ident.name, "rate_limited")
        elif resp.status >= 500:
            self._outcome(ident.name, "server_error")
        else:
            self._outcome(ident.name, "ok")
        return resp


def _retry_after(resp: Response, attempt: int) -> float:
    ra = (resp.headers or {}).get("retry-after") or (resp.headers or {}).get("Retry-After")
    try:
        return min(MAX_BACKOFF_S, max(0.2, float(ra)))
    except (TypeError, ValueError):
        return min(MAX_BACKOFF_S, 0.5 * (2 ** attempt))


def pick_health_urls(store, cfg) -> dict[str, str]:
    """Per role, a GET that role got 2xx on during discovery while anon was denied
    (so success proves THAT session is live). Prefers the configured whoami,
    then self endpoints (/me, /profile)."""
    import re
    out: dict[str, str] = {}
    anon = cfg.anon_role.name if cfg.anon_role else None
    anon_ok = set()
    anon_seen = set()
    if anon:
        for r in store.db.execute("SELECT url, status FROM requests WHERE role=? AND method='GET'",
                                  (anon,)):
            anon_seen.add(r["url"])
            if r["status"] and 200 <= r["status"] < 300:
                anon_ok.add(r["url"])
    self_re = re.compile(r"/(me|whoami|profile|account|self|current)(/|$|\?)", re.I)
    for role in cfg.authed_roles():
        if role.whoami:
            out[role.name] = role.whoami if role.whoami.startswith("http") else \
                cfg.target.rstrip("/") + role.whoami
            continue
        rows = store.db.execute(
            "SELECT DISTINCT url FROM requests WHERE role=? AND method='GET' AND "
            "status BETWEEN 200 AND 299 AND source != 'replay'", (role.name,)).fetchall()
        urls = [r["url"] for r in rows
                if r["url"] not in anon_ok and (not anon or r["url"] in anon_seen)]
        urls.sort(key=lambda u: (0 if self_re.search(u) else 1, len(u)))
        if urls:
            out[role.name] = urls[0]
    return out
