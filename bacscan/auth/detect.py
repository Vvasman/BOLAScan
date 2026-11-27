"""Auto-detect auth type from a pasted raw request / curl command.

The Claude skill uses this when a user pastes a captured request instead of a
clean token, so it can emit the right `auth:` block into scan.yaml.
"""
from __future__ import annotations

import re
import shlex
from typing import Any, Optional

from . import jwt_tools

COOKIE_SESSION_NAMES = (
    "PHPSESSID", "JSESSIONID", "connect.sid", "ASP.NET_SessionId", "ASPSESSIONID",
    "laravel_session", "sessionid", "_session_id", "_session", "sid", "SID",
    "CAKEPHP", "symfony", "express:sess",
)


def _parse_curl(text: str) -> tuple[dict[str, str], dict[str, str]]:
    """Return (headers, cookies) from a curl command."""
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    try:
        tokens = shlex.split(text)
    except ValueError:
        tokens = text.split()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-H", "--header") and i + 1 < len(tokens):
            hv = tokens[i + 1]
            if ":" in hv:
                k, v = hv.split(":", 1)
                headers[k.strip()] = v.strip()
            i += 2
            continue
        if tok in ("-b", "--cookie") and i + 1 < len(tokens):
            for pair in tokens[i + 1].split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    cookies[k.strip()] = v.strip()
            i += 2
            continue
        i += 1
    return headers, cookies


def _parse_raw_http(text: str) -> tuple[dict[str, str], dict[str, str]]:
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line and not line.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    cookie_hdr = headers.get("Cookie") or headers.get("cookie")
    if cookie_hdr:
        for pair in cookie_hdr.split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                cookies[k.strip()] = v.strip()
    return headers, cookies


def detect(text: str) -> dict[str, Any]:
    """Return a scan.yaml-ready `auth:` dict + notes."""
    text = text.strip()
    if text.lstrip().startswith("curl"):
        headers, cookies = _parse_curl(text)
    else:
        headers, cookies = _parse_raw_http(text)

    notes: list[str] = []

    # Authorization header
    authz = next((v for k, v in headers.items() if k.lower() == "authorization"), None)
    if authz:
        if authz.lower().startswith("bearer "):
            token = authz.split(" ", 1)[1].strip()
            kind = "JWT" if jwt_tools.looks_like_jwt(token) else "opaque"
            notes.append(f"Bearer token ({kind}).")
            if kind == "JWT":
                claims = jwt_tools.decode_claims(token)
                notes.append(f"JWT claims: {list((claims or {}).keys())}")
            return {"auth": {"type": "bearer", "token": token}, "notes": notes}
        if authz.lower().startswith("basic "):
            return {"auth": {"type": "basic", "username": "<user>", "password": "<pass>"},
                    "notes": ["Basic auth detected; fill username/password."]}

    # API key headers
    for k, v in headers.items():
        if k.lower() in ("x-api-key", "x-apikey", "apikey", "x-auth-token", "x-access-token"):
            return {"auth": {"type": "apikey", "location": "header", "name": k, "value": v},
                    "notes": [f"API key header {k}."]}

    # Session cookies
    if cookies:
        sess = [c for c in cookies if c in COOKIE_SESSION_NAMES]
        csrf_present = any(c.lower() in ("xsrf-token", "csrftoken", "csrf_token", "_csrf")
                           for c in cookies)
        notes.append(f"Session cookie(s): {sess or list(cookies)}")
        if csrf_present:
            notes.append("CSRF cookie present; set csrf: true.")
        return {"auth": {"type": "cookie", "cookies": cookies,
                         "csrf": True if csrf_present else False}, "notes": notes}

    return {"auth": None, "notes": ["No recognisable auth material found."]}
