"""Canary mutation engine — safely confirm state-changing Broken Access Control.

A write endpoint (PUT/PATCH/POST/DELETE) can't be confirmed by just replaying it:
a 2xx proves nothing (the server may have rejected the change) and firing it blind
can destroy real data. So we use canary objects and an owner read-back:

  cross-object (e.g. add yourself as owner of someone's group, edit their note):
     victim CREATES a throwaway object (its own) -> victim READS it (baseline) ->
     attacker performs the change against THAT object, carrying a fresh write
     marker -> victim READS IT BACK -> confirmed only if a field-level diff shows
     the attacker's marker or principal newly present -> victim DELETES it.

  self escalation (mass assignment on /users/me):
     attacker reads its own state from an independent self endpoint, PATCHes
     privilege fields, reads back independently (never trusting the PATCH echo),
     then restores EVERY injected field and verifies the restore.

  destructive (DELETE method-gap):
     victim creates a canary, proves it can read it, attacker DELETEs it, victim
     read-back must now 404/410.

Safety: every mutation is written to the store's `mutations` journal BEFORE it is
sent, with the request that undoes it; `bacscan cleanup` replays pending undos
after an interrupted run. If no safe lifecycle exists, nothing is sent and the
endpoint is reported as needs_validation (never fired blind).
"""
from __future__ import annotations

import json
import re
import uuid as uuidlib
from dataclasses import dataclass
from typing import Any, Optional

from ..model.endpoint import Endpoint
from ..model.templating import _flatten_json, is_self_path
# request-body fields that carry free text, where a canary/write marker can go
TEXT_FIELDS = ("name", "title", "text", "description", "body", "content", "comment",
               "label", "subject", "message", "note", "summary")
ELEVATED_ROLES = {"admin", "administrator", "superadmin", "superuser", "root", "owner"}
PRIV_BOOL_KEYS = ("isAdmin", "admin", "is_admin", "is_superuser", "superuser", "is_staff")


@dataclass
class Resource:
    name: str
    create: Optional[Endpoint] = None    # POST collection
    read: Optional[Endpoint] = None      # GET item
    delete: Optional[Endpoint] = None    # DELETE item


def _resource_name(ep: Endpoint) -> Optional[str]:
    from urllib.parse import urlparse
    segs = [s for s in urlparse(ep.skeleton_url).path.split("/") if s]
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
        if ep.operation:
            continue  # GraphQL ops are not REST resources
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
    restore_failed: bool = False     # a self-escalation could not be undone
    attack_status: Optional[int] = None


async def run_canary(send, ep: Endpoint, variant, attacker, victim,
                     resmap: dict[str, Resource], attacker_principal: Optional[str],
                     victim_principal: Optional[str], store=None,
                     self_reads: Optional[list[str]] = None) -> Optional[CanaryResult]:
    """Dispatch to the right canary pattern. `send(ident, method, url, body, headers)`
    returns a Response (with .status/.text). Returns None if no safe lifecycle."""
    journal = _Journal(store)
    label = variant.label
    is_self = is_self_path(ep.skeleton_url)
    if label == "mass_assign_create":
        name = _resource_name(ep)
        resource = resmap.get(name) if name else None
        return await _mass_assign_create(send, ep, variant, attacker, resource, journal)
    if label == "mass_assign":
        if is_self and ep.method in ("PATCH", "PUT", "POST"):
            return await _self_escalation(send, ep, variant, attacker, journal,
                                          self_reads or [])
        return None  # mass-assign on a non-self resource: needs_validation
    name = _resource_name(ep)
    resource = resmap.get(name) if name else None

    if ep.method == "DELETE":
        return await _destructive_canary(send, ep, variant, attacker, victim, resource,
                                         journal)
    return await _cross_object_canary(send, ep, variant, attacker, victim,
                                      resource, attacker_principal, journal)


# --------------------------------------------------------------------------- #
# journal + shared lifecycle helpers
# --------------------------------------------------------------------------- #
class _Journal:
    """Thin wrapper so the engine also runs (unjournaled) without a store."""

    def __init__(self, store):
        self.store = store

    def begin(self, kind, role, undo, detail=""):
        return self.store.journal_begin(kind, role, undo, detail) if self.store else None

    def update(self, jid, undo):
        if self.store and jid:
            self.store.journal_update_undo(jid, undo)

    def end(self, jid, state, detail=""):
        if self.store and jid:
            self.store.journal_end(jid, state, detail)


def _marker() -> str:
    return "bolacanary-" + uuidlib.uuid4().hex[:10]


def _dig_id(body: Any) -> Optional[str]:
    if isinstance(body, dict):
        for k in ("id", "uuid", "gid", "guid", "_id"):
            if k in body and isinstance(body[k], (str, int)):
                return str(body[k])
        for wrap in ("data", "item", "result", "object"):
            if isinstance(body.get(wrap), dict):
                found = _dig_id(body[wrap])
                if found:
                    return found
    return None


def create_body(create_ep: Optional[Endpoint], marker: str) -> dict:
    """A create body shaped like what the app actually sent (its observed request
    sample), with the marker placed in its free-text fields. Falls back to a
    generic {name,title,text} only when no sample was ever observed."""
    sample = create_ep.sample_body if create_ep is not None else None
    body = json.loads(json.dumps(sample)) if isinstance(sample, dict) else {}
    placed = False
    for k, v in list(body.items()):
        if isinstance(v, str) and k.lower() in TEXT_FIELDS:
            body[k] = marker
            placed = True
    if not placed:
        for k in ("name", "title", "text"):
            body.setdefault(k, marker)
    return body


def _with_write_marker(body: Any, wm: str) -> Any:
    """Put a fresh write marker in the attacker's write so a content change is
    provable by read-back (not just status codes)."""
    if not isinstance(body, dict):
        return body
    out = json.loads(json.dumps(body))
    placed = False
    for k, v in list(out.items()):
        if isinstance(v, str) and k.lower() in TEXT_FIELDS:
            out[k] = wm
            placed = True
    if not placed and not out:
        out = {"name": wm, "title": wm, "text": wm}
    elif not placed:
        out.setdefault("name", wm)
    return out


async def _create_canary(send, victim, resource: Resource, journal, kind: str):
    """Victim creates a canary it owns. Journaled BEFORE the create so even a crash
    mid-create leaves a trace (marker) to find the orphan."""
    marker = _marker()
    cm, cu, cb, ch = resource.create.fill()
    body = create_body(resource.create, marker)
    jid = journal.begin(kind, victim.name, {"method": None, "url": None},
                        detail=f"canary create {cu} marker={marker}")
    created = await send(victim, "POST", cu, body, None)
    if not created or created.status >= 300:
        journal.end(jid, "done", f"create rejected ({created.status if created else None})")
        return None
    canary_id = _dig_id(_safe_json(created.text))
    if canary_id is None:
        journal.end(jid, "orphaned", f"created but no id in response; marker={marker}")
        return None
    undo = None
    if resource.delete:
        dm, du, db, dh = resource.delete.fill(
            path_values={_first_slot(resource.delete): canary_id})
        undo = {"method": "DELETE", "url": du, "body": None}
        journal.update(jid, undo)
    return canary_id, marker, jid, undo


async def _cleanup_canary(send, victim, canary_id, jid, undo, journal) -> None:
    if not undo:
        journal.end(jid, "orphaned", f"no delete endpoint for canary {canary_id}")
        return
    r = await send(victim, undo["method"], undo["url"], undo.get("body"), None)
    if r is not None and (r.status < 300 or r.status in (404, 410)):
        journal.end(jid, "done", f"canary {canary_id} deleted")
    else:
        journal.end(jid, "failed", f"canary {canary_id} delete returned "
                                   f"{r.status if r else None}")


async def _readback(send, victim, resource: Resource, canary_id: str):
    rm, ru, rb, rh = resource.read.fill(path_values={_first_slot(resource.read): canary_id})
    return await send(victim, "GET", ru, None, None)


def _leaves(text: Optional[str]) -> set[tuple[str, str]]:
    """(json_path, value) scalar leaves; dict KEYS also appear as path segments,
    so a membership map {"2": "owner"} yields ('$.members.2', 'owner')."""
    data = _safe_json(text or "")
    if data is None:
        return set()
    return {(p, str(v)) for p, v in _flatten_json(data)}


PRINCIPAL_KEY = re.compile(r"(owner|user|member|author|assignee|creator|admin|uid|"
                           r"account|principal|_by$|^by$)", re.I)
COUNTER_KEY = re.compile(r"(version|revision|^rev$|count|seq|total|size|length|"
                         r"time|date|ts$|created|updated|modified|etag|nonce)", re.I)


def _dict_keys(path: str) -> list[str]:
    """Dict-key segments of a flattened json path ('$.a[0].b' -> ['a', 'b']);
    list indices are NOT keys (a list growing to 3 items must not match id 2)."""
    return re.findall(r"\.([^.\[\]]+)", path)


def field_change(before_text: Optional[str], after_text: Optional[str],
                 attacker_principal: Optional[str], write_marker: Optional[str]) -> Optional[str]:
    """Return a description of an attacker-caused change between two owner
    read-backs, or None. Only NEW/CHANGED leaves count, and only when they carry
    the attacker's write marker, or the attacker's principal as a dict KEY
    (membership maps like {"members": {"2": "owner"}}) or as the value of a
    principal-named field (owner/member/user/...). Counters and timestamps never
    count — a version bumping to 2 is not attacker id 2."""
    before, after = _leaves(before_text), _leaves(after_text)
    new = sorted(after - before)
    if write_marker:
        for path, val in new:
            if write_marker in val:
                return f"attacker's write marker now at {path}"
    if not attacker_principal:
        return None
    ap = str(attacker_principal)
    for path, val in new:
        keys = _dict_keys(path)
        leaf = keys[-1] if keys else ""
        if ap in keys:
            return f"attacker principal {ap} newly present as key at {path}={val}"
        if COUNTER_KEY.search(leaf):
            continue
        if val == ap and any(PRINCIPAL_KEY.search(k) for k in keys):
            return f"attacker principal {ap} newly present at {path}"
    return None


# --------------------------------------------------------------------------- #
# self escalation (mass assignment on the caller's own record)
# --------------------------------------------------------------------------- #
def _neutral(v: Any) -> Any:
    if isinstance(v, bool):
        return False
    if isinstance(v, list):
        return []
    if isinstance(v, dict):
        return {}
    if isinstance(v, (int, float)):
        return 0
    return ""


def privilege_delta(before: dict, after: dict, injected: dict) -> Optional[str]:
    """Did an injected privilege field actually take effect on the caller?"""
    for k in ("role", "roles"):
        if k in injected and k in after:
            a = after[k]
            vals = [a] if isinstance(a, str) else (a if isinstance(a, list) else [])
            bvals = before.get(k)
            bvals = [bvals] if isinstance(bvals, str) else (bvals or [])
            if any(str(x).lower() in ELEVATED_ROLES for x in vals) and \
                    not any(str(x).lower() in ELEVATED_ROLES for x in bvals):
                return f"{k} {before.get(k)!r} -> {after.get(k)!r}"
    for k in PRIV_BOOL_KEYS:
        if k in injected and after.get(k) is True and before.get(k) is not True:
            return f"{k} {before.get(k)!r} -> True"
    for k in ("tenant", "tenant_id", "org", "org_id"):
        if k in injected and k in after and k in before and after[k] != before[k] \
                and str(after[k]) == str(injected[k]):
            return f"{k} {before[k]!r} -> {after[k]!r} (moved into another tenant)"
    return None


async def _read_self(send, attacker, urls: list[str], want_keys: set[str]):
    """First self endpoint that returns a JSON object (prefer one exposing an
    injected key such as `role`)."""
    fallback = None
    for u in urls:
        r = await send(attacker, "GET", u, None, None)
        if r is None or not (200 <= r.status < 300):
            continue
        data = _safe_json(r.text)
        if not isinstance(data, dict):
            continue
        if want_keys & set(data):
            return u, data
        fallback = fallback or (u, data)
    return fallback if fallback else (None, None)


async def _mass_assign_create(send, ep, variant, attacker, resource,
                             journal) -> Optional[CanaryResult]:
    """Create an object with privilege fields injected; confirm the server PERSISTED
    a field the caller should not control (read the new object back), then delete
    it. A bare 2xx create is never enough — the field must survive the round trip."""
    injected = variant.body if isinstance(variant.body, dict) else {}
    marker = _marker()
    body = _with_write_marker(dict(injected), marker)
    cu = ep.fill()[1]
    jid = journal.begin("mass_assign_create", attacker.name,
                        {"method": None, "url": None},
                        detail=f"create-with-privilege on {cu} marker={marker}")
    created = await send(attacker, "POST", cu, body, variant.extra_headers)
    if created is None or created.status >= 300:
        journal.end(jid, "done", f"create rejected ({created.status if created else None})")
        return CanaryResult(False, "create with privilege fields was rejected", {},
                            attack_status=created.status if created else None)
    created_obj = _safe_json(created.text)
    canary_id = _dig_id(created_obj)
    # read the object back if we can (independent proof); else trust the create echo
    readback = created_obj
    undo = None
    if resource and resource.read and canary_id is not None:
        rb = await _readback(send, attacker, resource, canary_id)
        if rb is not None and rb.status == 200:
            readback = _safe_json(rb.text)
    if resource and resource.delete and canary_id is not None:
        du = resource.delete.fill(path_values={_first_slot(resource.delete): canary_id})[1]
        undo = {"method": "DELETE", "url": du, "body": None}
        journal.update(jid, undo)
    persisted = _privilege_persisted(readback, injected)
    try:
        return CanaryResult(
            confirmed=bool(persisted),
            detail=(f"server persisted attacker-controlled field(s) on create: {persisted}"
                    if persisted else
                    "privilege fields were not persisted on the created object"),
            evidence={"created_id": canary_id, "create_status": created.status,
                      "persisted": persisted,
                      "created_obj": _subset(readback, injected) if isinstance(readback, dict) else None},
            attack_status=created.status)
    finally:
        if undo:
            r = await send(attacker, "DELETE", undo["url"], None, None)
            journal.end(jid, "done" if (r and (r.status < 300 or r.status in (404, 410)))
                        else "failed", f"canary {canary_id} cleanup")
        else:
            journal.end(jid, "orphaned", f"no delete endpoint for created {canary_id}")


def _privilege_persisted(obj: Any, injected: dict) -> Optional[str]:
    """An injected privilege field that actually appears (changed) in the created
    object's representation."""
    if not isinstance(obj, dict):
        return None
    # Only UNAMBIGUOUS privilege grants count at create time. A `tenant` echo is
    # excluded: a created object carrying the creator's own tenant is normal, not
    # an attacker-controlled assignment (it would falsely confirm for same-tenant
    # pairs). Role elevation and privilege booleans are unambiguous.
    for k, v in injected.items():
        if k.lower() in TEXT_FIELDS:
            continue
        if k in obj:
            if k in ("role", "roles") and str(obj[k]).lower() in ELEVATED_ROLES:
                return f"{k}={obj[k]!r}"
            if k in PRIV_BOOL_KEYS and obj[k] is True:
                return f"{k}=True"
    return None


async def _self_escalation(send, ep, variant, attacker, journal,
                           self_reads: list[str]) -> Optional[CanaryResult]:
    me_url = ep.fill()[1]
    injected = variant.body if isinstance(variant.body, dict) else {}
    urls = list(dict.fromkeys([me_url] + list(self_reads)))
    read_url, before = await _read_self(send, attacker, urls, set(injected))
    if before is None:
        # without the original state we could not restore it — don't mutate
        return None

    # every injected key that changes something, restored to its original value
    # (or a neutral value when the key did not exist before)
    restore = {k: (before[k] if k in before else _neutral(v))
               for k, v in injected.items() if before.get(k) != v}
    if not restore:
        return CanaryResult(False, "injected fields already equal current state", {})
    jid = journal.begin("self_escalation", attacker.name,
                        {"method": ep.method, "url": me_url, "body": restore},
                        detail=f"mass-assign on {me_url}; restore={sorted(restore)}")
    resp = await send(attacker, ep.method, me_url, injected, variant.extra_headers)
    if resp is None:
        journal.end(jid, "done", "mutation not sent")
        return None

    # independent read-back — never trust the mutate response (APIs echo input)
    _, after = await _read_self(send, attacker, [read_url], set(injected))
    delta = privilege_delta(before, after, injected) if isinstance(after, dict) else None

    # ALWAYS restore, then verify the restore actually took
    await send(attacker, ep.method, me_url, restore, variant.extra_headers)
    _, final = await _read_self(send, attacker, [read_url], set(injected))
    restore_ok = isinstance(final, dict) and all(
        final.get(k) == before.get(k) for k in restore if k in before)
    journal.end(jid, "done" if restore_ok else "failed",
                "restored" if restore_ok else f"restore NOT verified: {final!r}"[:500])
    confirmed = None if after is None else bool(delta)
    return CanaryResult(
        confirmed=confirmed,
        detail=(f"mass-assignment changed the caller's privileges ({delta}); verified by "
                f"independent read-back of {read_url}" if delta else
                f"mass-assignment did not change privilege fields on read-back of {read_url}"),
        evidence={"read_url": read_url, "before": _subset(before, injected),
                  "after": _subset(after, injected) if isinstance(after, dict) else None,
                  "mutate_status": resp.status, "restore_ok": restore_ok},
        restore_failed=not restore_ok, attack_status=resp.status)


def _subset(d: dict, keys) -> dict:
    return {k: d.get(k) for k in keys if k in d}


# --------------------------------------------------------------------------- #
# cross-object write / destructive delete
# --------------------------------------------------------------------------- #
async def _cross_object_canary(send, ep, variant, attacker, victim, resource,
                               attacker_principal, journal) -> Optional[CanaryResult]:
    if not resource or not resource.create or not resource.read:
        return None  # no safe create/read lifecycle -> needs_validation
    made = await _create_canary(send, victim, resource, journal, "canary_create")
    if not made:
        return None
    canary_id, marker, jid, undo = made
    try:
        before = await _readback(send, victim, resource, canary_id)
        if before is None or before.status != 200:
            return None  # victim can't read its own canary: read-back proves nothing
        pslots = [s for s in ep.slots if s.loc == "path"]
        pv = {}
        if pslots:
            pv[pslots[0].name] = canary_id
            if len(pslots) >= 2 and attacker_principal:
                pv[pslots[-1].name] = attacker_principal
        m, u, b, h = ep.fill(path_values=pv)
        wm = _marker()
        body = _with_write_marker(b if b is not None else variant.body, wm)
        if isinstance(body, dict) and len(pslots) >= 2:
            body.setdefault("role", "owner")   # membership-style write
        atk = await send(attacker, m, u, body, h)
        after = await _readback(send, victim, resource, canary_id)
        change = field_change(before.text, after.text if after else "",
                              attacker_principal, wm) if after else None
        confirmed = bool(atk and atk.status < 300 and change)
        return CanaryResult(
            confirmed=confirmed,
            detail=(f"attacker write reflected in owner read-back of canary {canary_id}: "
                    f"{change}" if confirmed else
                    f"attacker write not reflected in owner read-back of canary {canary_id}"),
            evidence={"canary_id": canary_id, "attack_status": atk.status if atk else None,
                      "readback_status": after.status if after else None,
                      "change": change},
            attack_status=atk.status if atk else None)
    finally:
        await _cleanup_canary(send, victim, canary_id, jid, undo, journal)


async def _destructive_canary(send, ep, variant, attacker, victim, resource,
                              journal) -> Optional[CanaryResult]:
    if not resource or not resource.create or not resource.read:
        return None
    made = await _create_canary(send, victim, resource, journal, "canary_create")
    if not made:
        return None
    canary_id, marker, jid, undo = made
    gone = False
    try:
        pre = await _readback(send, victim, resource, canary_id)
        if pre is None or pre.status != 200:
            return None  # can't prove existence first -> a later 404 proves nothing
        slot = _first_slot(ep)
        m, u, b, h = ep.fill(path_values={slot: canary_id})
        atk = await send(attacker, ep.method, u, None, h)
        readback = await _readback(send, victim, resource, canary_id)
        gone = readback is not None and readback.status in (404, 410)
        confirmed = bool(atk and atk.status < 300 and gone)
        return CanaryResult(
            confirmed=confirmed,
            detail=f"non-owner DELETE {'removed' if gone else 'did not remove'} the "
                   f"victim's canary {canary_id} (owner read-back before=200, after="
                   f"{readback.status if readback else None})",
            evidence={"canary_id": canary_id, "attack_status": atk.status if atk else None,
                      "pre_status": pre.status,
                      "readback_status": readback.status if readback else None},
            attack_status=atk.status if atk else None)
    finally:
        if gone:
            journal.end(jid, "done", f"canary {canary_id} deleted by the attacker probe")
        else:
            await _cleanup_canary(send, victim, canary_id, jid, undo, journal)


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
