"""ValueGraph: which identifier values each identity owns.

Real apps reuse small integers (user id 2 vs product id 2), so plain "seen only
in A's data" ownership gets contaminated by public catalogs. We therefore track
two contexts per observation:

  * identity context — the value appeared in an ownership-bearing position: a
    field named id/sub/owner/user_id/account/.../email, a self endpoint
    (/me,/profile,/account), or a JWT claim. These decide principal ownership.
  * generic context  — any other appearance (e.g. a product id in a public list).

A value is owned by role A if A is the ONLY role to see it in identity context.
Generic-only values are kept as low-priority substitution fodder but never
override an identity attribution. This keeps public catalog ids from masking a
real user id.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

_IDISH = re.compile(r"^(\d+|[0-9a-fA-F-]{24,36}|\{[^}]*\})$")


def _norm(tok: str) -> str:
    tok = tok.lower().strip("{}")
    tok = re.sub(r"(_?(id|uuid|guid|key|no|num))$", "", tok)
    return tok[:-1] if tok.endswith("s") and len(tok) > 3 else tok


def value_context(source_url: str, json_path: str) -> set[str]:
    """Resource words a harvested value was seen under, for slot affinity.

    URL value  (json_path 'segN')        -> the path segment before it
    body value ('$.order_id')            -> 'order'
    body value ('$.id' / '$[0].id')      -> parent key, else the response URL's
                                            last non-id path segment
    """
    ctx: set[str] = set()
    path = urlparse(source_url or "").path if source_url and "://" in source_url else ""
    parts = path.split("/")
    m = re.fullmatch(r"seg(\d+)", json_path or "")
    if m:
        i = int(m.group(1))
        if 0 < i < len(parts) and parts[i - 1] and not _IDISH.match(parts[i - 1]):
            ctx.add(_norm(parts[i - 1]))
        return {c for c in ctx if c}
    keys = re.findall(r"\.([^.\[\]]+)", json_path or "")
    leaf = keys[-1] if keys else ""
    n = _norm(leaf)
    if n and n != "id" and leaf.lower() not in ("id", "uuid", "_id", "guid"):
        ctx.add(n)
    else:
        if len(keys) >= 2:
            ctx.add(_norm(keys[-2]))
        segs = [x for x in parts if x and not _IDISH.match(x)]
        if segs:
            ctx.add(_norm(segs[-1]))
    return {c for c in ctx if c}


@dataclass
class Observation:
    value: str
    vtype: str
    role: str
    endpoint: str
    json_path: str
    identity: bool


class ValueGraph:
    def __init__(self):
        self._id_roles: dict[str, set[str]] = defaultdict(set)   # identity-context roles
        self._any_roles: dict[str, set[str]] = defaultdict(set)  # any-context roles
        self._obs: list[Observation] = []

    def observe(self, value, vtype, role, endpoint, json_path, identity=False):
        self._any_roles[value].add(role)
        if identity:
            self._id_roles[value].add(role)
        self._obs.append(Observation(value, vtype, role, endpoint, json_path, identity))

    def owner_of(self, value: str) -> Optional[str]:
        """Prefer identity-context ownership; fall back to any-context."""
        idr = self._id_roles.get(value, set())
        if len(idr) == 1:
            return next(iter(idr))
        if len(idr) > 1:
            return "*"
        anyr = self._any_roles.get(value, set())
        if len(anyr) == 1:
            return next(iter(anyr))
        return "*" if anyr else None

    def is_identity_value(self, value: str) -> bool:
        return bool(self._id_roles.get(value))

    def resolved(self) -> list[tuple[Observation, str, float]]:
        """(observation, owner_role, weight) deduped by (value, owner, endpoint).

        weight: identity-owned 1.0, generic-owned 0.4, shared 0.1.
        """
        out = []
        seen = set()
        for ob in self._obs:
            owner = self.owner_of(ob.value)
            if owner in ("*", None):
                weight = 0.1
            elif self.is_identity_value(ob.value):
                weight = 1.0
            else:
                weight = 0.4
            key = (ob.value, owner, ob.endpoint)
            if key in seen:
                continue
            seen.add(key)
            out.append((ob, owner, weight))
        return out
