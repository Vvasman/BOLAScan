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

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from ..model.endpoint import Endpoint, Slot

from ..model.templating import is_self_path as _is_self_path

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ID_HEADERS = ["X-Account-Id", "X-User-Id", "X-User-ID", "X-Customer-Id",
              "X-Tenant-Id", "X-Org-Id", "X-Owner-Id", "X-Account"]
PRIV_FIELDS = {"role": "admin", "isAdmin": True, "admin": True, "is_admin": True,
               "permissions": ["admin"], "scope": "admin", "privilege": "admin"}
# when a slot is untyped/stringy, prefer identifier-shaped values over ints/emails
TYPE_PREF = {"uuid": 0, "objectid": 1, "hash": 2, "slug": 3, "int": 4, "email": 5}


# POST endpoints whose LAST path segment says "read" (search/query/...). Only these
# (plus GraphQL query operations and user-declared `scope.read_only_posts`) are
# replayed in read-only mode; any other POST is a write and goes to the canary.
READ_POST_SEG = re.compile(r"^(_?search|query|filter|lookup|find)$", re.I)


def is_read_like(ep: Endpoint, read_only_posts: list[str] = ()) -> bool:
    """A POST that only reads (GraphQL query, /search, user-declared)."""
    if ep.method.upper() != "POST":
        return False
    if ep.operation:
        q = (ep.sample_body or {}).get("query", "") if isinstance(ep.sample_body, dict) else ""
        return not q.lstrip().lower().startswith("mutation")
    segs = [x for x in urlparse(ep.skeleton_url).path.split("/") if x]
    if segs and READ_POST_SEG.match(segs[-1]):
        return True
    import fnmatch
    sig = ep.signature().lower()
    return any(fnmatch.fnmatch(sig, pat.lower()) for pat in read_only_posts)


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
    read_like: bool = False      # a POST that only reads (search/GraphQL query)
    # did the injected value's harvested resource-context match the slot's resource?
    # (a doc_uuid harvested from /documents, injected into /documents/{} -> True;
    # a user id injected into /reviews/{} -> False). Gates markerless confirms.
    ctx_match: bool = True
    # rebuild(replacements) -> (url, body, headers): the SAME request with injected
    # values swapped structurally (slot by slot). Used for the bogus-id control so
    # a victim id "2" never corrupts the host "127.0.0.1" by string replacement.
    rebuild: Optional[Callable[[dict[str, str]], tuple[str, Any, dict]]] = None

    @property
    def mutating(self) -> bool:
        return self.method.upper() not in SAFE_METHODS and not self.read_like


def _rebuilder(ep: Endpoint, pv=None, qv=None, bv=None, hv=None,
               pollution: Optional[tuple[str, str]] = None):
    """Closure that refills `ep` with the same slot values, except injected values
    mapped through `repl` — a structural (not string-replace) rebuild."""
    pv, qv, bv, hv = dict(pv or {}), dict(qv or {}), dict(bv or {}), dict(hv or {})

    def rebuild(repl: dict[str, str]):
        sub = lambda d: {k: repl.get(str(v), v) for k, v in d.items()}
        m, u, b, h = ep.fill(path_values=sub(pv), query_values=sub(qv),
                             body_values=sub(bv) or None)
        h = {**h, **sub(hv)}
        if pollution:
            name, val = pollution
            u = u + ("&" if "?" in u else "?") + f"{name}={repl.get(str(val), val)}"
        return u, b, h
    return rebuild


def _norm(tok: str) -> str:
    tok = tok.lower().strip("{}")
    tok = re.sub(r"(_?(id|uuid|guid|key|no|num))$", "", tok)
    return tok[:-1] if tok.endswith("s") and len(tok) > 3 else tok


def slot_context(ep: Endpoint, slot: Slot) -> set[str]:
    """Resource words a slot refers to: the path segment before it and its name
    (/api/orders/{oid} -> {'order', 'oid'->'o'}; json 'order_id' -> {'order'})."""
    ctx: set[str] = set()
    if slot.loc == "path":
        parts = urlparse(ep.skeleton_url).path.split("/")
        idx = None
        m = re.fullmatch(r"seg(\d+)", slot.name or "")
        if m:
            idx = int(m.group(1))           # concrete-URL slot: name encodes position
        else:
            for i, seg in enumerate(parts):
                if seg.strip("{}") == slot.name:
                    idx = i
                    break
        if idx is not None and 0 < idx < len(parts):
            prev = parts[idx - 1]
            if prev and not prev.startswith("{"):
                ctx.add(_norm(prev))
    name = slot.name or ""
    if name and not name.startswith("seg"):
        n = _norm(name)
        if n and n not in ("", "id"):
            ctx.add(n)
    return {c for c in ctx if c}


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


def _ctx_match(ep: Endpoint, slots, injected, value_ctx) -> bool:
    """True if any injected value was harvested under a resource matching any slot,
    OR no slot carries a resource context (nothing to disprove). False only when a
    slot HAS a resource context and NO injected value shares it."""
    want: set = set()
    for sl in slots:
        want |= slot_context(ep, sl)
    if not want:
        return True
    for v in injected:
        if value_ctx.get(str(v), set()) & want:
            return True
    return False


def build_variants(ep: Endpoint, attacker: dict, victim: dict,
                   victim_vals: dict[str, list[str]],   # vtype -> [values]
                   attacker_principal: Optional[str],
                   attacker_is_jwt: bool,
                   jwt_tamper_fns: Optional[list[tuple[str, Callable]]] = None,
                   base_denied: bool = True,
                   value_ctx: Optional[dict[str, set[str]]] = None,
                   read_like: bool = False) -> list[Variant]:
    """victim_vals: victim's owned identifier values grouped by type.
    value_ctx: value -> resource words it was seen under (ranks the right id
    for a slot: an /orders/{id} slot gets the victim's order id, not user id)."""
    variants: list[Variant] = []
    boundary = _boundary(attacker, victim)
    id_slots = ep.id_slots()
    path_q_slots = [s for s in id_slots if s.loc in ("path", "query")]
    value_ctx = value_ctx or {}
    # a self endpoint (/me, /profile) returns the CALLER's own object; swapping
    # identity or injecting an id header there is meaningless (you already own it).
    # Only mass-assignment (writing privilege fields to your own record) applies.
    is_self = _is_self_path(urlparse(ep.skeleton_url).path)

    def victim_value_for(slot: Slot) -> list[str]:
        # rank: resource-context match, exact type, type preference, harvest order
        want = slot_context(ep, slot)
        cands: list[tuple[int, int, int, int, str]] = []
        for vtype, vals in victim_vals.items():
            if not _compatible(slot.type, vtype):
                continue
            exact = 0 if vtype == slot.type else 1
            for i, v in enumerate(vals):
                ctx_hit = 0 if (want and want & value_ctx.get(v, set())) else 1
                cands.append((ctx_hit, exact, TYPE_PREF.get(vtype, 9), i, v))
        cands.sort(key=lambda t: t[:4])
        return list(dict.fromkeys(t[4] for t in cands))

    # ---- 1. identity swap (vertical): send endpoint as attacker, as-is ----- #
    # Only meaningful for endpoints with no victim-specific slot OR privileged ones.
    if not path_q_slots and not is_self:
        m, u, b, h = ep.fill()
        variants.append(Variant("identity_swap", m, u, b, h, boundary=boundary,
                                 note="same request as a lower-privilege identity",
                                 cwe="CWE-862", read_like=read_like))

    # ---- 2. foreign-object substitution (horizontal IDOR) ------------------ #
    # fill all path/query id slots with victim values (all slots together)
    if path_q_slots:
        combos = _slot_value_combos(path_q_slots, victim_value_for, per_slot=3)
        for pv, qv, injected in combos[:12]:
            m, u, b, h = ep.fill(path_values=pv, query_values=qv)
            variants.append(Variant("foreign_sub", m, u, b, h, boundary=boundary,
                                     note="victim object id substituted",
                                     injected=injected, cwe="CWE-639",
                                     read_like=read_like,
                                     rebuild=_rebuilder(ep, pv, qv),
                                     ctx_match=_ctx_match(ep, path_q_slots, injected, value_ctx)))

        # neighbour probe: if NO victim value was available for a single int slot,
        # the victim never leaked an id — try the attacker's own id ±1 so a plain
        # sequential-id IDOR is still caught. Only int slots, only when unfilled.
        if not combos and attacker_principal and str(attacker_principal).isdigit() \
                and len(path_q_slots) == 1 and path_q_slots[0].type in (None, "int"):
            slot = path_q_slots[0]
            base = int(attacker_principal)
            for guess in (base + 1, base - 1, base + 2):
                if guess < 0:
                    continue
                pv = {slot.name: str(guess)}
                m, u, b, h = ep.fill(path_values=pv)
                variants.append(Variant("neighbor", m, u, b, h, boundary=boundary,
                                         note=f"sequential-id probe (attacker id {base:+d})",
                                         injected=[str(guess)], cwe="CWE-639",
                                         read_like=read_like, ctx_match=False,
                                         rebuild=_rebuilder(ep, pv)))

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
                                     cwe="CWE-639", read_like=read_like,
                                     rebuild=_rebuilder(ep, bv=bv),
                                     ctx_match=_ctx_match(ep, body_slots, injected, value_ctx)))

    # ---- 4. mixed ownership (victim container + attacker principal) -------- #
    if len(path_q_slots) >= 2 and attacker_principal:
        # heuristic: first slot = container (victim), last = member/principal (attacker)
        container, member = path_q_slots[0], path_q_slots[-1]
        cvals = victim_value_for(container)
        if cvals and _compatible(member.type, _vtype_of(attacker_principal)):
            pv = {container.name: cvals[0], member.name: attacker_principal}
            bvals = {"role": "owner"} if ep.method not in SAFE_METHODS else None
            m, u, b, h = ep.fill(path_values=pv, body_values=bvals)
            variants.append(Variant("mixed_ownership", m, u, b, h, boundary="vertical",
                                     note="attacker principal into victim-owned container",
                                     injected=[cvals[0]], cwe="CWE-639",
                                     read_like=read_like,
                                     rebuild=_rebuilder(ep, pv, bv=bvals)))

    # ---- 5. parameter pollution ------------------------------------------- #
    if path_q_slots and attacker_principal:
        slot = path_q_slots[0]
        cand = victim_value_for(slot)
        if cand and slot.loc == "query":
            # ?param=own&param=victim (both values)
            qv = {slot.name: attacker_principal}
            m, u, b, h = ep.fill(query_values=qv)
            u2 = u + ("&" if "?" in u else "?") + f"{slot.name}={cand[0]}"
            variants.append(Variant("param_pollution", m, u2, b, h, boundary=boundary,
                                     note="duplicate param own+victim", injected=[cand[0]],
                                     cwe="CWE-639", read_like=read_like,
                                     rebuild=_rebuilder(ep, qv=qv,
                                                        pollution=(slot.name, cand[0]))))

    # ---- 6. mass assignment (privilege field injection) ------------------- #
    if ep.method in ("POST", "PUT", "PATCH") and not read_like:
        body = dict(ep.sample_body) if isinstance(ep.sample_body, dict) else {}
        body.update(PRIV_FIELDS)
        if victim.get("tenant"):
            body["tenant"] = victim["tenant"]
        # create (collection POST) vs. item write get different canary lifecycles:
        # a create reads back the NEW object; an item write reads back the target.
        is_create = ep.method == "POST" and not any(s.loc == "path" for s in ep.slots)
        label = "mass_assign_create" if is_create else "mass_assign"
        variants.append(Variant(label, ep.method, ep.fill()[1], body, {},
                                 boundary="vertical", note="privilege fields injected",
                                 cwe="CWE-915"))

    # ---- 7. header injection (id in trusted header) ----------------------- #
    # Only when there's no path/query id slot to substitute (header is then the
    # only injection vector). Sweep the victim's top identity ints (user id may
    # not be the first int owned) across a few common id headers.
    if not path_q_slots and not is_self:
        hdr_vals = (victim_vals.get("int", [])[:2] + victim_vals.get("uuid", [])[:1])
        for val in hdr_vals:
            for hdr in ID_HEADERS[:4]:
                m, u, b, h = ep.fill()
                h = dict(h); h[hdr] = str(val)
                variants.append(Variant("header_inject", m, u, b, h, boundary=boundary,
                                         note=f"victim id in {hdr}", injected=[val],
                                         cwe="CWE-639", read_like=read_like,
                                         rebuild=_rebuilder(ep, hv={hdr: str(val)})))

    # ---- 8/9. escalation variants — only where the attacker is denied ----- #
    # No point bypassing/tampering an endpoint the attacker already reaches.
    if base_denied:
        if attacker_is_jwt and jwt_tamper_fns:
            for tlabel, fn in jwt_tamper_fns:
                m, u, b, h = ep.fill()
                variants.append(Variant("jwt_tamper", m, u, b, h, token_transform=fn,
                                         boundary="vertical",
                                         note=f"forged JWT ({tlabel})",
                                         cwe="CWE-287", read_like=read_like))
        base_url = ep.fill()[1]
        for label, mutated in _path_bypasses(base_url):
            variants.append(Variant("bypass_path", ep.method, mutated, ep.fill()[2], {},
                                     boundary="vertical", note=f"path bypass: {label}",
                                     cwe="CWE-862", read_like=read_like))
        # header-based authz bypass — GET only (never changes state)
        if ep.method == "GET":
            from urllib.parse import urlparse as _up
            admin_path = _up(base_url).path
            for hdr, val in BYPASS_HEADERS:
                h = {hdr: val.replace("{admin_path}", admin_path)}
                variants.append(Variant("bypass_header", "GET", base_url, None, h,
                                         boundary="vertical",
                                         note=f"header bypass: {hdr}", cwe="CWE-862",
                                         read_like=read_like))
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
    segs = path.rstrip("/").split("/")
    last = segs[-1] if segs else ""
    out = []
    variants = {
        "trailing_slash": path + "/" if not path.endswith("/") else path[:-1],
        "case": _swapcase_last(path),
        "dot_json": path + ".json",
        "semicolon": path + ";/",
        "matrix_param": path + ";x=1",
        "double_slash": path + "//",
        "encoded_dot": path + "/%2e",
        "path_traversal_segment": "/".join(segs[:-1] + ["x", "..", last]) if last else path,
        "trailing_dot": path + ".",
        "null_byte": path + "%00",
    }
    # API version downgrade: /api/v2/x -> /api/v1/x
    vm = re.search(r"/v(\d+)/", path)
    if vm and int(vm.group(1)) > 1:
        variants["version_downgrade"] = path.replace(
            f"/v{vm.group(1)}/", f"/v{int(vm.group(1)) - 1}/", 1)
    for label, newpath in variants.items():
        if newpath != path:
            out.append((label, urlunparse((p.scheme, p.netloc, newpath, p.params, p.query, ""))))
    return out


# read-only header bypasses: trick a reverse-proxy/authz layer into granting access.
# Only safe (non-state-changing) headers; GET requests only.
BYPASS_HEADERS = [
    ("X-Original-URL", "{admin_path}"),
    ("X-Rewrite-URL", "{admin_path}"),
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Remote-Addr", "127.0.0.1"),
    ("X-Custom-IP-Authorization", "127.0.0.1"),
]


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
