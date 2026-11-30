"""Static endpoint extraction from JS/HTML.

Catches runtime-built URLs that a non-executing crawler misses: fetch()/axios/
$http calls and string literals that look like API paths. Mirrors katana's `-jc`.
No execution — pure regex over downloaded script text.
"""
from __future__ import annotations

import re
from typing import Iterable

# URL-ish string literals: absolute paths and api-shaped relatives.
PATH_RE = re.compile(r"""['"`](/(?:api|rest|v\d|graphql|admin|user|account)[A-Za-z0-9_\-/{}.:$]*)['"`]""")
FETCH_RE = re.compile(r"""(?:fetch|axios\.\w+|\$http\.\w+|\.(?:get|post|put|patch|delete))\s*\(\s*['"`]([^'"`]+)['"`]""")
# Angular/React route tables
ROUTE_RE = re.compile(r"""path\s*:\s*['"`]([^'"`]+)['"`]""")

NAV_RE = re.compile(r"""(?:\b(?:to|href)\s*:|\bnavigate\(|\.push\(|createFileRoute\()\s*['"`](/[^'"`]*)['"`]""")
ROUTE_SHAPE_RE = re.compile(r"^/?(?:[a-z][A-Za-z0-9_\-]*|:\w+\??|\{\w+\}|\[\w+\]|\$\w+)"
                            r"(?:/(?:[A-Za-z0-9_\-]+|:\w+\??|\{\w+\}|\[\w+\]|\$\w+))*/?$")
ASSET_RE = re.compile(r"\.(?:js|css|png|svg|jpe?g|ico|woff2?)$", re.I)


def extract_endpoints(text: str) -> set[str]:
    found: set[str] = set()
    for m in PATH_RE.finditer(text):
        found.add(m.group(1))
    for m in FETCH_RE.finditer(text):
        u = m.group(1)
        if u.startswith(("/", "http")) or u.startswith("api"):
            found.add(u if u.startswith("/") else "/" + u.lstrip("/"))
    return {f for f in found if len(f) > 1 and not f.startswith("//")}


def extract_routes(text: str) -> set[str]:
    """Client-router paths (route tables and programmatic navigation). These are
    PAGES to visit in a browser, not API endpoints."""
    out: set[str] = set()
    for rx in (ROUTE_RE, NAV_RE):
        for m in rx.finditer(text):
            r = m.group(1)
            # reject SVG path data, MIME types, regexes... anything not path-shaped
            if ROUTE_SHAPE_RE.match(r) and not ASSET_RE.search(r):
                out.add("/" + r.lstrip("/"))
    return out


def extract_script_srcs(html: str, base: str) -> set[str]:
    from urllib.parse import urljoin
    srcs = set()
    for m in re.finditer(r"""<script[^>]+src=['"]([^'"]+)['"]""", html, re.I):
        srcs.add(urljoin(base, m.group(1)))
    return srcs
