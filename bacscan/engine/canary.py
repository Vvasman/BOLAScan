"""Canary mutation engine — safely confirm state-changing Broken Access Control.

A write endpoint (PUT/PATCH/POST/DELETE) can't be confirmed by just replaying it:
a 2xx proves nothing (the server may have rejected the change) and firing it blind
can destroy real data. So we use canary objects and an owner read-back:

  cross-object (e.g. add yourself as owner of someone's group):
     victim CREATES a throwaway object (its own)  ->  attacker performs the
     privileged change against THAT object  ->  victim READS IT BACK and we check
     the change is reflected (attacker principal present / elevated)  ->  victim
     DELETES the canary (cleanup).

  self escalation (mass assignment on /users/me):
     attacker reads its own state, PATCHes privilege fields, reads back to see if
     the privilege actually changed, then restores the original value.

  destructive (DELETE method-gap):
     victim creates a canary, attacker DELETEs it, victim read-back should 404.

Resource create/read/delete siblings are discovered from the endpoint set by
resource name. If no safe lifecycle exists, the endpoint is left as
needs_validation (never fired blind).
"""
from __future__ import annotations

import json
import re
import uuid as uuidlib
from dataclasses import dataclass
from typing import Any, Callable, Optional

from ..model.endpoint import Endpoint

RESOURCE_RE = re.compile(r"/(?:api|rest|v\d+)?/?([a-zA-Z][a-zA-Z0-9_-]*)")


@dataclass
class Resource:
    name: str
    create: Optional[Endpoint] = None    # POST collection
    read: Optional[Endpoint] = None      # GET item
    delete: Optional[Endpoint] = None    # DELETE item


def _resource_name(ep: Endpoint) -> Optional[str]:
    from urllib.parse import urlparse
    segs = [s for s in urlparse(ep.skeleton_url).path.split("/") if s]
    # first non-version, non-'api' segment
    for s in segs:
        if s in ("api", "rest") or re.fullmatch(r"v\d+", s):
            continue
        if s.startswith("{"):
            continue
        return s
    return None


def _item_path_depth(ep: Endpoint) -> int:
    from urllib.parse import urlparse
    return sum(1 for s in urlparse(ep.skeleton_url).path.split("/")
              if s.startswith("{") or _is_typed(s))


def _is_typed(seg: str) -> bool:
    from ..model.templating import classify
    return bool(classify(seg)) if seg else False


def build_resource_map(endpoints: list[Endpoint]) -> dict[str, Resource]:
    res: dict[str, Resource] = {}
    for ep in endpoints:
        name = _resource_name(ep)
        if not name:
            continue
        r = res.setdefault(name, Resource(name=name))
        depth = _item_path_depth(ep)
        if ep.method == "POST" and depth == 0:
            r.create = r.create or ep
        elif ep.method == "GET" and depth == 1:
            r.read = r.read or ep
        elif ep.method == "DELETE" and depth == 1:
            r.delete = r.delete or ep
    return res


@dataclass
class CanaryResult:
    confirmed: Optional[bool]        # True/False/None(can't verify)
    detail: str
    evidence: dict


async def run_canary(send, ep: Endpoint, variant, attacker, victim,
                     resmap: dict[str, Resource], attacker_principal: Optional[str],
                     victim_principal: Optional[str]) -> Optional[CanaryResult]:
    """Dispatch to the right canary pattern. `send(ident, method, url, body, headers)`
    returns a Response (with .status/.text). Returns None if no safe lifecycle."""
    label = variant.label
    is_self = bool(re.search(r"/(me|self|profile|account)(/|$)", ep.skeleton_url))
    if label == "mass_assign":
        if is_self and ep.method in ("PATCH", "PUT", "POST"):
            return await _self_escalation(send, ep, variant, attacker)
        return None  # mass-assign on a non-self resource: leave as needs_validation
    name = _resource_name(ep)
    resource = resmap.get(name) if name else None

    if ep.method == "DELETE":
        return await _destructive_canary(send, ep, variant, attacker, victim, resource)
    # cross-object write (PUT/PATCH/POST into a victim-owned container)
    return await _cross_object_canary(send, ep, variant, attacker, victim,
                                      resource, attacker_principal)


def _marker() -> str:
    return "bolacanary-" + uuidlib.uuid4().hex[:10]


def _dig_id(body: Any) -> Optional[str]:
    if isinstance(body, dict):
        for k in ("id", "uuid", "gid", "guid", "_id"):
            if k in body and isinstance(body[k], (str, int)):
                return str(body[k])
    return None


async def _self_escalation(send, ep, variant, attacker) -> Optional[CanaryResult]:
    """Attacker mass-assigns privilege to itself; read-back shows the change."""
    me_url = ep.fill()[1]

    def role_from(resp):
        return _role_of(resp.text) if (resp and 200 <= resp.status < 300) else None

    # baseline self state (read-back GET may not exist on the same path)
    before = await send(attacker, "GET", me_url, None, None)
    before_role = role_from(before)
    # perform the mutation (role->admin etc.)
    resp = await send(attacker, ep.method, me_url, variant.body, variant.extra_headers)
    if resp is None:
        return None
    # read back: prefer an independent GET, else trust the mutate response body
    after = await send(attacker, "GET", me_url, None, None)
    after_role = role_from(after) or _role_of(resp.text)
    elevated = bool(after_role and after_role.lower() in ("admin", "superadmin", "root", "owner"))
    # escalation if role is now privileged and wasn't before (or before unknown)
    changed = elevated and (before_role is None or before_role != after_role)
    # ALWAYS restore after a mutate, so we never leave the target elevated even if
    # we judged it unchanged — a dirty role would poison later tests / re-logins.
    restore = before_role if before_role else "user"
    await send(attacker, ep.method, me_url, {"role": restore}, variant.extra_headers)
    return CanaryResult(
        confirmed=bool(changed),
        detail=f"mass-assignment {'changed' if changed else 'did not change'} caller role "
               f"{before_role!r} -> {after_role!r}",
        evidence={"before_role": before_role, "after_role": after_role,
                  "mutate_status": resp.status})


def _role_of(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    try:
        b = json.loads(text)
    except Exception:
        return None
    for k in ("role", "roles"):
        if isinstance(b, dict) and k in b:
            v = b[k]
            return v if isinstance(v, str) else json.dumps(v)
    return None


async def _cross_object_canary(send, ep, variant, attacker, victim, resource,
                               attacker_principal) -> Optional[CanaryResult]:
    if not resource or not resource.create or not resource.read:
        return None  # no safe create/read lifecycle -> leave as needs_validation
    marker = _marker()
    # victim creates a canary object it owns
    cm, cu, cb, ch = resource.create.fill()
    created = await send(victim, "POST", cu, {"name": marker, "title": marker}, None)
    if not created or created.status >= 300:
        return None
    canary_id = _dig_id(_safe_json(created.text))
    if canary_id is None:
        return None
    try:
        # attacker performs the privileged change against the victim's canary
        # fill the mutating endpoint's first path slot with the canary id and the
        # member/last slot with the attacker's own principal.
        pslots = [s for s in ep.slots if s.loc == "path"]
        pv = {}
        if pslots:
            pv[pslots[0].name] = canary_id
            if len(pslots) >= 2 and attacker_principal:
                pv[pslots[-1].name] = attacker_principal
        m, u, b, h = ep.fill(path_values=pv, body_values={"role": "owner"})
        atk = await send(attacker, m, u, b, h)
        # victim reads the canary back
        rm, ru, rb, rh = resource.read.fill(path_values={_first_slot(resource.read): canary_id})
        readback = await send(victim, "GET", ru, None, None)
        reflected = _change_reflected(readback.text if readback else "", attacker_principal, marker)
        confirmed = bool(atk and atk.status < 300 and reflected)
        return CanaryResult(
            confirmed=confirmed,
            detail=f"attacker change {'reflected' if reflected else 'not reflected'} in "
                   f"owner read-back of canary {canary_id}",
            evidence={"canary_id": canary_id, "attack_status": atk.status if atk else None,
                      "readback_status": readback.status if readback else None})
    finally:
        # cleanup: victim deletes the canary
        if resource.delete:
            dm, du, db, dh = resource.delete.fill(path_values={_first_slot(resource.delete): canary_id})
            await send(victim, "DELETE", du, None, None)


async def _destructive_canary(send, ep, variant, attacker, victim, resource) -> Optional[CanaryResult]:
    if not resource or not resource.create or not resource.read:
        return None
    marker = _marker()
    cm, cu, cb, ch = resource.create.fill()
    created = await send(victim, "POST", cu, {"text": marker, "name": marker}, None)
    if not created or created.status >= 300:
        return None
    canary_id = _dig_id(_safe_json(created.text))
    if canary_id is None:
        return None
    # attacker deletes the victim's canary
    slot = _first_slot(ep)
    m, u, b, h = ep.fill(path_values={slot: canary_id})
    atk = await send(attacker, ep.method, u, None, h)
    # victim reads back: should be gone if the attacker's delete took effect
    rslot = _first_slot(resource.read)
    rm, ru, rb, rh = resource.read.fill(path_values={rslot: canary_id})
    readback = await send(victim, "GET", ru, None, None)
    gone = readback is not None and readback.status == 404
    confirmed = bool(atk and atk.status < 300 and gone)
    if not gone and resource.delete:  # cleanup if attacker didn't delete it
        dm, du, db, dh = resource.delete.fill(path_values={_first_slot(resource.delete): canary_id})
        await send(victim, "DELETE", du, None, None)
    return CanaryResult(
        confirmed=confirmed,
        detail=f"non-owner DELETE {'removed' if gone else 'did not remove'} the victim's canary",
        evidence={"canary_id": canary_id, "attack_status": atk.status if atk else None,
                  "readback_status": readback.status if readback else None})


def _first_slot(ep: Endpoint) -> str:
    for s in ep.slots:
        if s.loc == "path":
            return s.name
    return "id"


def _safe_json(text: str) -> Any:
    try:
        return json.loads(text)
    except Exception:
        return None


def _change_reflected(readback_text: str, attacker_principal: Optional[str], marker: str) -> bool:
    if not readback_text:
        return False
    low = readback_text.lower()
    if attacker_principal and str(attacker_principal).lower() in low:
        # attacker principal now present AND elevated role nearby
        if "owner" in low or "admin" in low:
            return True
    return False
