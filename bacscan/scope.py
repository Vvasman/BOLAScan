"""Scope enforcement + rate limiting — the safety gate.

Every request the scanner makes passes through `Scope.allowed(method, url)`.
This keeps us on the authorized origin(s) and away from destructive endpoints
(logout, account deletion, password change) even if discovery turns them up.
"""
from __future__ import annotations

import asyncio
import fnmatch
import time
from urllib.parse import urlparse

from .config import ScanConfig


class Scope:
    def __init__(self, cfg: ScanConfig):
        self.origins = [o.rstrip("/") for o in cfg.scope.origins]
        self._origin_parts = [urlparse(o) for o in self.origins]
        self.deny = cfg.scope.deny

    def in_origin(self, url: str) -> bool:
        p = urlparse(url)
        for o in self._origin_parts:
            if p.scheme == o.scheme and p.netloc == o.netloc:
                # if origin specified a path prefix, honour it
                if o.path and o.path not in ("", "/") and not p.path.startswith(o.path):
                    continue
                return True
        return False

    def _denied(self, method: str, url: str) -> bool:
        path = urlparse(url).path or "/"
        method = method.upper()
        for rule in self.deny:
            rule = rule.strip()
            if " " in rule:
                m, pat = rule.split(" ", 1)
                if m.upper() in (method, "*") and self._match(pat.strip(), path, url):
                    return True
            else:
                if self._match(rule, path, url):
                    return True
        return False

    @staticmethod
    def _match(pat: str, path: str, url: str) -> bool:
        pat_l = pat.lower()
        # match against path and full url, case-insensitive glob
        return (
            fnmatch.fnmatch(path.lower(), pat_l)
            or fnmatch.fnmatch(url.lower(), pat_l)
            or (pat_l.strip("*") and pat_l.strip("*") in path.lower())
        )

    def allowed(self, method: str, url: str) -> tuple[bool, str]:
        """Return (ok, reason). reason is '' when allowed."""
        if not self.in_origin(url):
            return False, f"out-of-scope origin: {urlparse(url).netloc}"
        if self._denied(method, url):
            return False, "matches deny rule"
        return True, ""


class RateLimiter:
    """Token-bucket-ish limiter: caps requests-per-second and concurrency."""

    def __init__(self, rps: float, concurrency: int):
        self.min_interval = 1.0 / rps if rps > 0 else 0.0
        self.sem = asyncio.Semaphore(concurrency)
        self._last = 0.0
        self._lock = asyncio.Lock()

    async def __aenter__(self):
        await self.sem.acquire()
        async with self._lock:
            now = time.monotonic()
            wait = self.min_interval - (now - self._last)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()
        return self

    async def __aexit__(self, *exc):
        self.sem.release()
        return False
