"""Endpoint model: a reusable request skeleton the mutator can fill.

An Endpoint holds a method, a skeleton URL whose dynamic segments are named
placeholders ({uid}, {doc_uuid}) or typed ({int}, {uuid}), a list of typed slots
(path/query/body/header), and an optional sample body. `fill()` produces a
concrete (method, url, body) given chosen slot values, which is what gets replayed
as the attacker. `signature()` gives a stable key so the same logical endpoint
discovered from different sources collapses to one row.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse, urlunparse

from .templating import classify, extract_params

PLACEHOLDER = re.compile(r"\{([^}]+)\}")
TYPED_SEG = {"int", "uuid", "objectid", "hash", "email", "slug"}


@dataclass
class Slot:
    loc: str                 # path|query|body|header
    name: str                # placeholder/param/field/header name
    type: Optional[str]      # int|uuid|... (may be None)
    json_path: Optional[str] = None
    example: Optional[str] = None
    id_like: bool = True


@dataclass
class Endpoint:
    method: str
    skeleton_url: str                 # with {placeholders}
    slots: list[Slot] = field(default_factory=list)
    sample_body: Any = None           # a REQUEST body (never a response)
    source: str = ""
    db_id: Optional[int] = None
    operation: Optional[str] = None   # GraphQL operation name (many ops share one URL)
    sample_response: Any = None       # a response body observed for this endpoint

    # ---- signature for dedupe --------------------------------------------- #
    def signature(self) -> str:
        p = urlparse(self.skeleton_url)
        segs = []
        for seg in p.path.split("/"):
            if not seg:
                segs.append(seg)
            elif PLACEHOLDER.match(seg) or classify(seg):
                segs.append("{}")
            else:
                segs.append(seg)
        sig = f"{self.method} {'/'.join(segs)}"
        return f"{sig}#{self.operation}" if self.operation else sig

    # ---- slot access ------------------------------------------------------ #
    def path_slots(self) -> list[Slot]:
        return [s for s in self.slots if s.loc == "path"]

    def id_slots(self) -> list[Slot]:
        return [s for s in self.slots if s.id_like]

    # ---- fill ------------------------------------------------------------- #
    def fill(self, path_values: dict[str, str] = None,
             query_values: dict[str, str] = None,
             body_values: dict[str, str] = None,
             header_values: dict[str, str] = None,
             extra_headers: dict[str, str] = None) -> tuple[str, str, Any, dict]:
        """Return (method, concrete_url, body, headers)."""
        path_values = path_values or {}
        p = urlparse(self.skeleton_url)
        # fill path placeholders/typed segments by name, else in order
        if path_values:
            path = "/".join(_fill_path_in_order(p.path, self.path_slots(), path_values))
        else:
            path = p.path

        # query
        from urllib.parse import parse_qsl, urlencode
        q = dict(parse_qsl(p.query))
        if query_values:
            q.update({k: str(v) for k, v in query_values.items()})
        url = urlunparse((p.scheme, p.netloc, path, p.params, urlencode(q), p.fragment))

        # body — GET/HEAD never carry one (a body on a read is never what the app sent)
        if self.method.upper() in ("GET", "HEAD"):
            body = None
            body_values = None
        else:
            body = json.loads(json.dumps(self.sample_body)) if self.sample_body else None
        if body_values:
            if not isinstance(body, dict):
                body = {}
            for k, v in body_values.items():
                _set_json_path(body, k, v)

        headers = dict(extra_headers or {})
        if header_values:
            headers.update({k: str(v) for k, v in header_values.items()})
        return self.method, url, body, headers

    # ---- constructors ----------------------------------------------------- #
    @classmethod
    def from_openapi(cls, method: str, url: str, params: list[dict], source: str = "openapi") -> "Endpoint":
        """url keeps named {placeholders}; params carry loc/name/type from the spec."""
        slots = [Slot(loc=p["loc"], name=p.get("name", ""), type=p.get("type"),
                      json_path=p.get("json_path"), example=str(p["example"]) if p.get("example") else None,
                      id_like=p.get("id_like", p["loc"] == "path"))
                 for p in params]
        return cls(method=method, skeleton_url=url, slots=slots, source=source)

    # ---- (de)serialization to the store endpoints row --------------------- #
    def to_row(self) -> dict:
        return {"method": self.method, "template": self.signature(),
                "params": [s.__dict__ for s in self.slots],
                "sample_url": self.skeleton_url, "sample_body": self.sample_body,
                "sample_response": self.sample_response,
                "source": self.source}

    @classmethod
    def from_row(cls, row) -> "Endpoint":
        slots = [Slot(**s) for s in json.loads(row["params"] or "[]")]
        body = None
        if row["sample_body"]:
            try:
                body = json.loads(row["sample_body"])
            except Exception:
                body = None
        resp = None
        keys = row.keys()
        if "sample_response" in keys and row["sample_response"]:
            try:
                resp = json.loads(row["sample_response"])
            except Exception:
                resp = None
        template = row["template"] or ""
        op = template.split("#", 1)[1] if "#" in template else None
        return cls(method=row["method"], skeleton_url=row["sample_url"] or "",
                   slots=slots, sample_body=body, source=row["source"] or "",
                   db_id=row["id"], operation=op, sample_response=resp)

    @classmethod
    def from_concrete(cls, method: str, url: str, body: Any, source: str = "") -> "Endpoint":
        template, params = extract_params(method, url, body)
        p = urlparse(url)
        # build skeleton: replace classified path segments with typed placeholders
        segs = []
        for seg in p.path.split("/"):
            t = classify(seg) if seg else None
            segs.append("{" + t + "}" if t else seg)
        skeleton = urlunparse((p.scheme, p.netloc, "/".join(segs), "", "", ""))
        slots = [Slot(loc=pr["loc"], name=pr.get("name", ""), type=pr.get("type"),
                      json_path=pr.get("json_path"), example=pr.get("value"),
                      id_like=pr.get("id_like", pr["loc"] == "path"))
                 for pr in params]
        return cls(method=method, skeleton_url=skeleton, slots=slots,
                   sample_body=body, source=source)


def _first(d: dict) -> Any:
    return next(iter(d.values()))


def _fill_path_in_order(path: str, path_slots: list[Slot], values: dict[str, str]) -> list[str]:
    """Fill path placeholders/typed segments with values, by name then by order."""
    vals_by_name = {k: v for k, v in values.items()}
    ordered_vals = list(values.values())
    out = []
    vi = 0
    for seg in path.split("/"):
        m = PLACEHOLDER.match(seg)
        is_typed = bool(classify(seg)) if seg else False
        if m and m.group(1) in vals_by_name:
            out.append(str(vals_by_name[m.group(1)]))
        elif (m or is_typed):
            if vi < len(ordered_vals):
                out.append(str(ordered_vals[vi])); vi += 1
            else:
                out.append(seg)
        else:
            out.append(seg)
    return out


def _set_json_path(obj: Any, path: str, value: Any) -> None:
    """Set a value at a simple $.a.b / $.a[0].b / field-name path (lists ok)."""
    if path.startswith("$."):
        path = path[2:]
    elif path.startswith("$"):
        path = path[1:]
    parts = [p for p in re.split(r"\.|\[|\]", path) if p]
    cur = obj
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        key: Any = int(part) if (isinstance(cur, list) and part.isdigit()) else part
        if isinstance(cur, list):
            if not isinstance(key, int):
                return
            while len(cur) <= key:
                cur.append(None)
            if last:
                cur[key] = value
            else:
                if not isinstance(cur[key], (dict, list)):
                    cur[key] = [] if parts[i + 1].isdigit() else {}
                cur = cur[key]
            continue
        if last:
            cur[key] = value
        else:
            nxt = cur.get(key)
            if not isinstance(nxt, (dict, list)):
                nxt = [] if parts[i + 1].isdigit() else {}
                cur[key] = nxt
            cur = nxt
