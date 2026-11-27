"""Import pre-mapped attack surface from external recon/crawl tools.

Users often already have output from ReconSpider, katana, gau, waybackurls,
hakrawler, gospider, or a Burp/ZAP export. Rather than re-crawl, we ingest it.
One autodetecting loader handles the common shapes:

  * plain text  — one URL (or "METHOD URL") per line  (gau, waybackurls,
                  hakrawler, gospider, ReconSpider url dumps)
  * JSONL       — one JSON object per line; katana `-jsonl` uses
                  {"request":{"method","endpoint"},...}; others use {"url":...}
  * JSON        — an array of URL strings, or of objects with a url/endpoint
                  field (ReconSpider JSON, generic crawlers)

Everything is normalised to {method, url, body, source}. Out-of-scope URLs are
dropped later by the scope gate, so importing a broad dump is safe.
"""
from __future__ import annotations

import json
from typing import Any, Optional

_URL_KEYS = ("url", "endpoint", "uri", "request_url", "link", "address", "location")
_METHOD_KEYS = ("method", "verb", "http_method")


def _from_obj(obj: dict[str, Any], source: str) -> Optional[dict[str, Any]]:
    # katana shape: {"request": {"method","endpoint"}, "response": {...}}
    req = obj.get("request") if isinstance(obj.get("request"), dict) else obj
    url = None
    for k in _URL_KEYS:
        if isinstance(req.get(k), str):
            url = req[k]
            break
    if not url:
        return None
    method = "GET"
    for k in _METHOD_KEYS:
        if isinstance(req.get(k), str):
            method = req[k].upper()
            break
    body = req.get("body") or req.get("postData")
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except Exception:
            pass
    return {"method": method, "url": url, "body": body, "source": source}


def _parse_line(line: str, source: str) -> Optional[dict[str, Any]]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    # JSONL?
    if line[0] in "{[":
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                return _from_obj(obj, source)
        except Exception:
            pass
    # "METHOD URL" or bare URL
    parts = line.split()
    if len(parts) == 2 and parts[0].isupper() and parts[1].startswith(("http", "/")):
        return {"method": parts[0], "url": parts[1], "body": None, "source": source}
    if parts and parts[0].startswith(("http://", "https://")):
        return {"method": "GET", "url": parts[0], "body": None, "source": source}
    return None


def load_import(path: str) -> list[dict[str, Any]]:
    """Autodetect and load one recon/crawl export into normalised requests."""
    source = f"import:{path.rsplit('/', 1)[-1]}"
    with open(path, "r", errors="replace") as fh:
        text = fh.read()
    stripped = text.lstrip()
    out: list[dict[str, Any]] = []
    # whole-file JSON (array of strings or objects, or a wrapper object)
    if stripped.startswith("["):
        try:
            arr = json.loads(text)
            for item in arr:
                if isinstance(item, str) and item.startswith(("http", "/")):
                    out.append({"method": "GET", "url": item, "body": None, "source": source})
                elif isinstance(item, dict):
                    r = _from_obj(item, source)
                    if r:
                        out.append(r)
            if out:
                return _dedupe(out)
        except Exception:
            pass
    elif stripped.startswith("{"):
        try:
            obj = json.loads(text)
            # common wrappers: {"urls":[...]} / {"endpoints":[...]} / {"results":[...]}
            for key in ("urls", "endpoints", "results", "items", "data"):
                if isinstance(obj.get(key), list):
                    for item in obj[key]:
                        if isinstance(item, str):
                            out.append({"method": "GET", "url": item, "body": None, "source": source})
                        elif isinstance(item, dict):
                            r = _from_obj(item, source)
                            if r:
                                out.append(r)
                    if out:
                        return _dedupe(out)
            single = _from_obj(obj, source)
            if single:
                return [single]
        except Exception:
            pass
    # line-based (txt or jsonl)
    for line in text.splitlines():
        r = _parse_line(line, source)
        if r:
            out.append(r)
    return _dedupe(out)


def _dedupe(reqs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    out = []
    for r in reqs:
        key = (r["method"], r["url"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out
