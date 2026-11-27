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

DENIED_BODY = re.compile(
    r'("error"\s*:\s*"(forbidden|unauthorized|access[_ ]?denied|not[_ ]?allowed|'
    r'permission|denied)"|access denied|not authori[sz]ed|forbidden|'
    r'you (do not|don\'?t) have permission|insufficient (privileg|permission))', re.I)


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
    if not body:
        return False
    return bool(DENIED_BODY.search(body[:5000]))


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
