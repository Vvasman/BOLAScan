"""Import concrete requests from a HAR file (and Postman collections).

HAR entries are real requests with method/url/headers/body — ideal seeds for the
scanner because they are already parameterised with live values.
"""
from __future__ import annotations

import json
from typing import Any


def load_har(path: str) -> list[dict[str, Any]]:
    with open(path) as fh:
        data = json.load(fh)
    out = []
    for entry in data.get("log", {}).get("entries", []):
        req = entry.get("request", {})
        url = req.get("url")
        if not url:
            continue
        body = None
        pd = req.get("postData", {})
        if pd.get("text"):
            try:
                body = json.loads(pd["text"])
            except Exception:
                body = pd["text"]
        out.append({"method": req.get("method", "GET").upper(), "url": url,
                    "body": body, "source": "har"})
    return out


def load_postman(path: str) -> list[dict[str, Any]]:
    with open(path) as fh:
        data = json.load(fh)
    out: list[dict[str, Any]] = []

    def walk(items):
        for it in items:
            if "item" in it:
                walk(it["item"])
            elif "request" in it:
                r = it["request"]
                url = r.get("url")
                if isinstance(url, dict):
                    url = url.get("raw")
                body = None
                b = r.get("body", {})
                if b.get("raw"):
                    try:
                        body = json.loads(b["raw"])
                    except Exception:
                        body = b["raw"]
                if url:
                    out.append({"method": r.get("method", "GET").upper(),
                                "url": url, "body": body, "source": "postman"})
    walk(data.get("item", []))
    return out
