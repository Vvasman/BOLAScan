"""CORS access-control check (CWE-942).

A permissive CORS policy that reflects an arbitrary Origin AND allows credentials
lets any site read authenticated responses cross-origin — an access-control
failure. We probe representative authed endpoints with a foreign Origin and look
for a reflected ACAO + ACAC:true.
"""
from __future__ import annotations

from ..auth.base import Request

EVIL_ORIGIN = "https://bolascan-evil.example"


async def check_cors(send, ident, endpoints, scope, limit: int = 8) -> list[dict]:
    """Return a list of CORS findings {url, acao, acac}. `send(ident, method, url,
    body, headers)` returns a Response."""
    findings = []
    tested = 0
    seen = set()
    for ep in endpoints:
        if ep.method != "GET":
            continue
        url = ep.fill()[1]
        if "{" in url or url in seen:
            continue
        seen.add(url)
        ok, _ = scope.allowed("GET", url)
        if not ok:
            continue
        resp = await send(ident, "GET", url, None, {"Origin": EVIL_ORIGIN})
        if resp is None:
            continue
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()
        reflects = acao == EVIL_ORIGIN or acao == "*"
        if reflects and acac == "true" and acao != "*":  # '*' + creds is ignored by browsers
            findings.append({"url": url, "acao": acao, "acac": acac})
        tested += 1
        if tested >= limit:
            break
    return findings
