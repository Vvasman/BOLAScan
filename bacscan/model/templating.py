"""URL templating + identifier classification.

Collapses concrete URLs to templates (/api/Users/12 -> /api/Users/{int}) and
classifies the dynamic segments so we know which slots carry object identifiers
worth cross-substituting. Also extracts identifier-bearing params from query
strings and JSON bodies (by json-path).
"""
from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import parse_qsl, urlparse

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
OBJECTID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
INT_RE = re.compile(r"^\d+$")
HASH_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# a slug that is probably an id, not a word: has a digit or is long/hex-ish
SLUGID_RE = re.compile(r"^(?=.*\d)[A-Za-z0-9_-]{6,}$")
# date / datetime fragments (YYYY-MM, YYYY-MM-DD, ISO timestamps). These satisfy
# the slug shape (digits + length) but are NOT object identifiers — treating a
# response timestamp like "2026-11" as an id lets it be harvested as an ownership
# value and then substring-match a victim's unrelated data, a false positive.
DATEISH_RE = re.compile(r"^\d{4}-\d{2}(-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?)?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?$")


_SELF_WORDS = {"me", "self", "whoami", "current", "profile"}


def is_self_path(path: str) -> bool:
    """True if the URL path's final non-id segment names the caller's own record
    (/api/me, /users/me, /me/profile). Mid-path matches like /account/statement
    are NOT self endpoints."""
    from urllib.parse import urlparse
    p = urlparse(path).path if "://" in path else path
    segs = [x for x in p.split("/") if x and not x.startswith("{")]
    return bool(segs) and segs[-1].lower() in _SELF_WORDS


def classify(value: str) -> Optional[str]:
    """Return the identifier type of a value, or None if it's not id-like."""
    v = value
    if INT_RE.match(v):
        return "int"
    if UUID_RE.match(v):
        return "uuid"
    if OBJECTID_RE.match(v):
        return "objectid"
    if EMAIL_RE.match(v):
        return "email"
    if HASH_RE.match(v):
        return "hash"
    if DATEISH_RE.match(v):
        return None            # a date/timestamp is not an object identifier
    if SLUGID_RE.match(v):
        return "slug"
    return None


def _seg_token(seg: str) -> Optional[str]:
    t = classify(seg)
    return f"{{{t}}}" if t else None


def templatize_path(path: str) -> tuple[str, list[dict[str, Any]]]:
    """Return (template, path_params). Path params note their index + type + value."""
    parts = path.split("/")
    out = []
    params = []
    for i, seg in enumerate(parts):
        if not seg:
            out.append(seg)
            continue
        tok = _seg_token(seg)
        if tok:
            params.append({"loc": "path", "name": f"seg{i}", "index": i,
                           "type": tok.strip("{}"), "value": seg})
            out.append(tok)
        else:
            out.append(seg)
    return "/".join(out), params


def _flatten_json(obj: Any, prefix: str = "$") -> list[tuple[str, Any]]:
    """Yield (json_path, value) for scalar leaves."""
    out: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_flatten_json(v, f"{prefix}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_flatten_json(v, f"{prefix}[{i}]"))
    else:
        out.append((prefix, obj))
    return out


# body field names that frequently carry identifiers / ownership
ID_FIELD_HINT = re.compile(
    r"(^|_)(id|uuid|guid|user_?id|owner|account|group_?id|tenant|org|basket|"
    r"customer|member|doc|order|project|team)(_?id)?$", re.I)


def extract_params(method: str, url: str, body: Any = None) -> tuple[str, list[dict[str, Any]]]:
    """Return (method+template key, params) for an observed request."""
    p = urlparse(url)
    template, params = templatize_path(p.path)
    # query params
    for k, v in parse_qsl(p.query):
        t = classify(v)
        params.append({"loc": "query", "name": k, "type": t, "value": v,
                       "id_like": bool(t) or bool(ID_FIELD_HINT.search(k))})
    # body params (json)
    if isinstance(body, (dict, list)):
        for jpath, val in _flatten_json(body):
            if not isinstance(val, (str, int)):
                continue
            t = classify(str(val))
            name = jpath.split(".")[-1].split("[")[0]
            id_like = bool(t) or bool(ID_FIELD_HINT.search(name))
            if id_like:
                params.append({"loc": "body", "name": name, "json_path": jpath,
                               "type": t, "value": str(val), "id_like": True})
    return template, params


def id_param_slots(params: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Params that look like object identifiers (candidates for substitution)."""
    out = []
    for p in params:
        if p["loc"] == "path" and p.get("type"):
            out.append(p)
        elif p.get("id_like") and p.get("type"):
            out.append(p)
        elif p.get("id_like"):  # named like an id even if value not classified
            out.append(p)
    return out
