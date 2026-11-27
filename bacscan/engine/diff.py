"""Response comparison + signal extraction.

The scanner decides access-control outcomes by comparing an attacker's response
to several baselines (victim's own response, anon's response, a nonexistent-id
control). This module normalises bodies (masking volatile fields), measures
structural similarity, detects victim-specific markers, and recognises
"denied-in-200" bodies so a soft-deny isn't mistaken for access.
"""
from __future__ import annotations

import json
import re
from difflib import SequenceMatcher
from typing import Any, Optional

VOLATILE_KEYS = re.compile(
    r"(time|date|ts|timestamp|created|updated|modified|expires|exp|iat|nonce|"
    r"csrf|token|etag|request_?id|trace|seed|random|now)", re.I)

DENY_TEXT = re.compile(
    r'(forbidden|unauthori[sz]ed|access[_ ]?denied|not[_ ]?allowed|permission|denied|'
    r'not authori[sz]ed|you (do not|don\'?t) have permission|insufficient '
    r'(privileg|permission|scope)|not permitted)', re.I)
# keys under which an API puts its error text
ERROR_KEYS = ("error", "errors", "message", "detail", "msg", "error_description",
              "reason")
# envelope keys that may sit next to an error without making it "data"
# (incl. RFC 7807 problem+json: type/title/status/instance)
ENVELOPE_KEYS = ("code", "status", "status_code", "statusCode", "data", "type", "title",
                 "instance", "path", "timestamp", "success", "ok", "error_code")
# payload keys whose presence means "this is data, not an error envelope"
DATA_KEYS = ("data", "result", "results", "items", "item", "records")


def parse(body: Optional[str]) -> Any:
    if not body:
        return None
    try:
        return json.loads(body)
    except Exception:
        return body


def _mask(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("<v>" if VOLATILE_KEYS.search(k) else _mask(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask(v) for v in obj]
    return obj


def _canon(obj: Any) -> str:
    return json.dumps(_mask(obj), sort_keys=True, default=str)


def similarity(a: Optional[str], b: Optional[str]) -> float:
    """Structural similarity 0..1 of two response bodies (volatile-masked)."""
    pa, pb = parse(a), parse(b)
    if pa is None or pb is None:
        if not a and not b:
            return 1.0
        return SequenceMatcher(None, a or "", b or "").ratio()
    # structure keys match?
    ca, cb = _canon(pa), _canon(pb)
    if ca == cb:
        return 1.0
    return SequenceMatcher(None, ca, cb).ratio()


def is_denied_body(body: Optional[str]) -> bool:
    """A soft deny ("200 but forbidden"). Only an error-SHAPED response counts:
      * JSON object whose error/message/detail text reads as a denial and which
        carries no real data payload (GraphQL: errors + null data);
      * a short non-JSON body reading as a denial.
    A real object that merely contains the word "forbidden" (a film title, a
    policy text) is NOT a denial."""
    if not body:
        return False
    data = parse(body)
    if isinstance(data, dict):
        payload = [k for k in DATA_KEYS if data.get(k) not in (None, {}, [])]
        if "data" in data and isinstance(data.get("data"), dict) and \
                all(v is None for v in data["data"].values()):
            payload = [k for k in payload if k != "data"]   # GraphQL null data
        if payload:
            return False
        err_text = " ".join(json.dumps(data[k], default=str) for k in ERROR_KEYS if k in data)
        if not err_text:
            return False
        # an error envelope is small; a big object with a 'title' is just data
        other = [k for k in data if k not in ERROR_KEYS and k not in ENVELOPE_KEYS]
        return bool(DENY_TEXT.search(err_text)) and len(other) <= 1
    if isinstance(data, list):
        return False
    text = body.strip()
    return len(text) <= 1000 and bool(DENY_TEXT.search(text))


def find_markers(body: Optional[str], markers: list[str]) -> list[str]:
    """Return which victim-specific markers appear in the body."""
    if not body:
        return []
    low = body.lower()
    return [m for m in markers if m and str(m).lower() in low]


def status_class(code: int) -> str:
    return f"{code // 100}xx"


def body_len(body: Optional[str]) -> int:
    return len(body or "")
