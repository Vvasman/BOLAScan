"""Attack-variant generation — the dynamic-value engine.

Given one endpoint, an attacker role and a victim role, produce rebuilt requests
that cross an authorization boundary using the VICTIM's harvested identifiers.
This is what separates BOLAScan from blind token-swap replay: we don't resend the
attacker's own request as another token, we substitute the victim's real object
ids (and compose attacker-principal + victim-container requests).

Each Variant is tagged `mutating` (non-safe HTTP method) so the test engine can
gate it behind --allow-mutations / the canary engine.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..model.endpoint import Endpoint, Slot

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ID_HEADERS = ["X-Account-Id", "X-User-Id", "X-User-ID", "X-Customer-Id",
              "X-Tenant-Id", "X-Org-Id", "X-Owner-Id", "X-Account"]
PRIV_FIELDS = {"role": "admin", "isAdmin": True, "admin": True, "is_admin": True,
               "permissions": ["admin"], "scope": "admin", "privilege": "admin"}
# when a slot is untyped/stringy, prefer identifier-shaped values over ints/emails
TYPE_PREF = {"uuid": 0, "objectid": 1, "hash": 2, "slug": 3, "int": 4, "email": 5}


@dataclass
class Variant:
    label: str
    method: str
    url: str
    body: Any
    extra_headers: dict[str, str] = field(default_factory=dict)
    token_transform: Optional[Callable[[str], Optional[str]]] = None
    boundary: str = "horizontal"
    note: str = ""
    injected: list[str] = field(default_factory=list)   # victim markers we injected
    cwe: str = "CWE-639"

    @property
    def mutating(self) -> bool:
        return self.method.upper() not in SAFE_METHODS


def _compatible(slot_type: Optional[str], value_type: str) -> bool:
    if slot_type in (None, "slug", "str", "hash"):
        return True  # untyped / stringy path accepts any identifier
    if slot_type == value_type:
        return True
    if slot_type == "uuid" and value_type in ("uuid", "slug"):
        return True
    if slot_type == "int" and value_type == "int":
        return True
    return False


def _boundary(attacker, victim) -> str:
    if attacker.get("level", 0) == 0:
        return "unauth"
    if attacker.get("tenant") and victim.get("tenant") and attacker["tenant"] != victim["tenant"]:
        return "tenant"
    if attacker.get("level", 0) < victim.get("level", 0):
        return "vertical"
    return "horizontal"


def build_variants(ep: Endpoint, attacker: dict, victim: dict,
                   victim_vals: dict[str, list[str]],   # vtype -> [values]
                   attacker_principal: Optional[str],
                   attacker_is_jwt: bool,
                   jwt_tamper_fn: Optional[Callable] = None,
                   base_denied: bool = True) -> list[Variant]:
    """victim_vals: victim's owned identifier values grouped by type."""
    variants: list[Variant] = []
    boundary = _boundary(attacker, victim)
    id_slots = ep.id_slots()
    path_q_slots = [s for s in id_slots if s.loc in ("path", "query")]

    def victim_value_for(slot: Slot) -> list[str]:
        # order by type-preference so a uuid/slug slot isn't filled with an int
        cands: list[tuple[int, int, str]] = []
        for vtype, vals in victim_vals.items():
            if not _compatible(slot.type, vtype):
                continue
            exact = 0 if vtype == slot.type else 1
            for v in vals:
                cands.append((exact, TYPE_PREF.get(vtype, 9), v))
        cands.sort(key=lambda t: (t[0], t[1]))
        return list(dict.fromkeys(v for _, _, v in cands))

    # ---- 1. identity swap (vertical): send endpoint as attacker, as-is ----- #
    # Only meaningful for endpoints with no victim-specific slot OR privileged ones.
    if not path_q_slots:
        m, u, b, h = ep.fill()
        variants.append(Variant("identity_swap", m, u, b, h, boundary=boundary,
                                 note="same request as a lower-privilege identity",
                                 cwe="CWE-862"))

    # ---- 2. foreign-object substitution (horizontal IDOR) ------------------ #
    # fill all path/query id slots with victim values (all slots together)
    if path_q_slots:
        combos = _slot_value_combos(path_q_slots, victim_value_for)
        for pv, qv, injected in combos[:8]:
            m, u, b, h = ep.fill(path_values=pv, query_values=qv)
            variants.append(Variant("foreign_sub", m, u, b, h, boundary=boundary,
                                     note="victim object id substituted",
                                     injected=injected, cwe="CWE-639"))

    # ---- 3. body id substitution (BOLA in JSON body) ----------------------- #
    body_slots = [s for s in id_slots if s.loc == "body"]
    if body_slots and ep.sample_body is not None:
        bv, injected = {}, []
        for s in body_slots:
            cand = victim_value_for(s)
            if cand:
                bv[s.json_path or s.name] = cand[0]
                injected.append(cand[0])
        if bv:
            m, u, b, h = ep.fill(body_values=bv)
            variants.append(Variant("foreign_sub_body", m, u, b, h, boundary=boundary,
                                     note="victim id in body", injected=injected,
                                     cwe="CWE-639"))

    # ---- 4. mixed ownership (victim container + attacker principal) -------- #
    if len(path_q_slots) >= 2 and attacker_principal:
        # heuristic: first slot = container (victim), last = member/principal (attacker)
        container, member = path_q_slots[0], path_q_slots[-1]
        cvals = victim_value_for(container)
        if cvals and _compatible(member.type, _vtype_of(attacker_principal)):
            pv = {container.name: cvals[0], member.name: attacker_principal}
            body = dict(PRIV_FIELDS) if ep.sample_body is not None or ep.method != "GET" else None
            bvals = {"role": "owner"}
            m, u, b, h = ep.fill(path_values=pv, body_values=bvals)
            variants.append(Variant("mixed_ownership", m, u, b, h, boundary="vertical",
                                     note="attacker principal into victim-owned container",
                                     injected=[cvals[0]], cwe="CWE-639"))

    # ---- 5. parameter pollution ------------------------------------------- #
    if path_q_slots and attacker_principal:
        slot = path_q_slots[0]
        cand = victim_value_for(slot)
        if cand and slot.loc == "query":
            # ?param=own&param=victim (both values)
            m, u, b, h = ep.fill(query_values={slot.name: attacker_principal})
            u2 = u + ("&" if "?" in u else "?") + f"{slot.name}={cand[0]}"
            variants.append(Variant("param_pollution", m, u2, b, h, boundary=boundary,
                                     note="duplicate param own+victim", injected=[cand[0]],
                                     cwe="CWE-639"))

    # ---- 6. mass assignment (privilege field injection) ------------------- #
    if ep.method in ("POST", "PUT", "PATCH"):
        body = dict(ep.sample_body) if isinstance(ep.sample_body, dict) else {}
        body.update(PRIV_FIELDS)
        if victim.get("tenant"):
            body["tenant"] = victim["tenant"]
        variants.append(Variant("mass_assign", ep.method, ep.fill()[1], body, {},
                                 boundary="vertical", note="privilege fields injected",
                                 cwe="CWE-915"))

    # ---- 7. header injection (id in trusted header) ----------------------- #
    # Only when there's no path/query id slot to substitute (header is then the
    # only injection vector). Sweep the victim's top identity ints (user id may
    # not be the first int owned) across a few common id headers.
    if not path_q_slots:
        hdr_vals = (victim_vals.get("int", [])[:2] + victim_vals.get("uuid", [])[:1])
        for val in hdr_vals:
            for hdr in ID_HEADERS[:4]:
                m, u, b, h = ep.fill()
                h = dict(h); h[hdr] = str(val)
                variants.append(Variant("header_inject", m, u, b, h, boundary=boundary,
                                         note=f"victim id in {hdr}", injected=[val],
                                         cwe="CWE-639"))

    # ---- 8/9. escalation variants — only where the attacker is denied ----- #
    # No point bypassing/tampering an endpoint the attacker already reaches.
    if base_denied:
        if attacker_is_jwt and jwt_tamper_fn is not None:
            m, u, b, h = ep.fill()
            variants.append(Variant("jwt_tamper", m, u, b, h, token_transform=jwt_tamper_fn,
                                     boundary="vertical", note="elevated/forged JWT claims",
                                     cwe="CWE-287"))
        base_url = ep.fill()[1]
        for label, mutated in _path_bypasses(base_url):
            variants.append(Variant("bypass_path", ep.method, mutated, ep.fill()[2], {},
                                     boundary="vertical", note=f"path bypass: {label}",
                                     cwe="CWE-862"))
        for verb in _verb_swaps(ep.method):
            variants.append(Variant("bypass_verb", verb, base_url, None,
                                     {"X-HTTP-Method-Override": ep.method},
                                     boundary="vertical", note=f"verb swap {ep.method}->{verb}",
                                     cwe="CWE-862"))

    return variants


def _slot_value_combos(slots, value_for, per_slot: int = 2):
    """Produce (path_values, query_values, injected) tuples filling each slot.

    For each slot we try its top `per_slot` candidate values (so an ambiguously
    typed slot tries e.g. a uuid AND an int), holding the other slots at their
    best value. Also one all-at-once combo filling every slot with its best value.
    """
    combos = []
    best = {s.name: value_for(s) for s in slots}
    # all-at-once with each slot's best value
    pv, qv, injected = {}, {}, []
    for s in slots:
        cand = best[s.name]
        if cand:
            (pv if s.loc == "path" else qv)[s.name] = cand[0]
            injected.append(cand[0])
    if injected:
        combos.append((pv, qv, injected))
    # per-slot sweep over top candidates
    for s in slots:
        cand = best[s.name]
        for val in cand[:per_slot]:
            pv1, qv1 = {}, {}
            # fill this slot with `val`, others with their best
            for other in slots:
                ov = val if other.name == s.name else (best[other.name][0] if best[other.name] else None)
                if ov is not None:
                    (pv1 if other.loc == "path" else qv1)[other.name] = ov
            if s.name in ({**pv1, **qv1}):
                combos.append((pv1, qv1, [val]))
    # dedupe
    seen, out = set(), []
    for c in combos:
        key = (tuple(sorted(c[0].items())), tuple(sorted(c[1].items())))
        if key not in seen:
            seen.add(key)
            out.append(c)
    return out


def _path_bypasses(url: str) -> list[tuple[str, str]]:
    from urllib.parse import urlparse, urlunparse
    p = urlparse(url)
    path = p.path
    out = []
    variants = {
        "trailing_slash": path + "/" if not path.endswith("/") else path[:-1],
        "case": _swapcase_last(path),
        "dot_json": path + ".json",
        "semicolon": path + ";/",
    }
    for label, newpath in variants.items():
        if newpath != path:
            out.append((label, urlunparse((p.scheme, p.netloc, newpath, p.params, p.query, ""))))
    return out


def _swapcase_last(path: str) -> str:
    segs = path.rstrip("/").split("/")
    if segs and segs[-1]:
        segs[-1] = segs[-1].capitalize() if segs[-1][0].islower() else segs[-1].lower()
    return "/".join(segs)


def _verb_swaps(method: str) -> list[str]:
    # Verb-swap bypass via X-HTTP-Method-Override can trigger the original
    # (state-changing) method, so we don't emit it in the read-only variant set.
    # Method-override abuse is covered conceptually by the canary engine instead.
    return []


def _vtype_of(value: str) -> str:
    from ..model.templating import classify
    return classify(str(value)) or "slug"
