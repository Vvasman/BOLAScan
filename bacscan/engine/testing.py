"""run_test: rebuild + replay cross-identity requests and score candidates.

For each endpoint and each (attacker, victim) pair, build attack variants with
the victim's harvested ids, send them as the attacker, and compare the attacker's
response to three baselines:
  * victim's private response to the SAME rebuilt request (what the object really is)
  * the anonymous response (is it just public?)
  * a bogus-id control sent by the attacker (did the id actually matter?)
Signals go to scoring.score() -> (verdict, score). Findings carry a stable
fingerprint keyed to the root cause, so re-runs and multiple pairs dedupe.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import uuid as uuidlib
from typing import Any, Optional

from ..auth.base import Identity, Request
from ..auth.factory import build_identity, build_provider
from ..auth import jwt_tools
from ..config import ScanConfig, Role
from ..model.endpoint import Endpoint
from ..model.templating import classify
from ..scope import RateLimiter, Scope
from ..store import Store
from . import canary, cors, diff, mutators
from .scoring import Signals, score


def _bhash(method: str, url: str, body: Any) -> str:
    return hashlib.sha1(f"{method}|{url}|{json.dumps(body, sort_keys=True, default=str)}"
                        .encode()).hexdigest()[:16]


def _fingerprint(ep: Endpoint, variant_label: str, boundary: str) -> str:
    fam = variant_label.replace("_body", "")
    raw = f"{ep.signature()}|{fam}|{boundary}"
    return "bac-" + hashlib.sha1(raw.encode()).hexdigest()[:16]


def _owned_values_by_type(store: Store, role: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    rows = store.db.execute(
        "SELECT value, vtype FROM values_ WHERE owner_role=? AND weight>=0.4 "
        "ORDER BY weight DESC, length(value) ASC, value ASC", (role,)).fetchall()
    for r in rows:
        out.setdefault(r["vtype"], [])
        if r["value"] not in out[r["vtype"]]:
            out[r["vtype"]].append(r["value"])
    return out


def _victim_markers(store: Store, victim: str, injected: list[str]) -> list[str]:
    """Victim-specific values we did NOT inject (email/username/secret-ish)."""
    rows = store.db.execute(
        "SELECT DISTINCT value, vtype FROM values_ WHERE owner_role=? AND weight>=0.4",
        (victim,)).fetchall()
    markers = []
    inj = {str(i) for i in injected}
    for r in rows:
        v = str(r["value"])
        if v in inj:
            continue
        if r["vtype"] in ("email", "slug", "hash", "uuid") or "@" in v:
            markers.append(v)
    return markers


def _principal_of(store: Store, role: str) -> Optional[str]:
    r = store.db.execute(
        "SELECT value FROM values_ WHERE owner_role=? AND vtype='int' AND weight>=1.0 "
        "ORDER BY length(value) ASC LIMIT 1", (role,)).fetchone()
    if r:
        return r["value"]
    r = store.db.execute(
        "SELECT value FROM values_ WHERE owner_role=? AND weight>=1.0 LIMIT 1", (role,)).fetchone()
    return r["value"] if r else None


def _random_control_value(vtype: str) -> str:
    if vtype == "int":
        return "99990001"
    if vtype == "uuid":
        return str(uuidlib.uuid4())
    return "bacscan-nonexistent-" + uuidlib.uuid4().hex[:8]


def run_test(cfg: ScanConfig) -> int:
    return asyncio.run(_run_test_async(cfg))


async def _run_test_async(cfg: ScanConfig) -> int:
    store = Store.latest()
    scope = Scope(cfg)
    limiter = RateLimiter(cfg.rate.rps, cfg.rate.concurrency)
    idents = {r.name: build_identity(r, cfg.target, cfg.rate.timeout) for r in cfg.roles}
    roles_by_name = {r.name: r for r in cfg.roles}
    for ident in idents.values():
        await ident.ensure_ready()

    # fresh findings for this test pass (re-runnable within one run db)
    store.db.execute("DELETE FROM findings")
    store.db.execute("DELETE FROM attempts")
    store.db.commit()

    endpoints = store.load_endpoints()
    anon_name = cfg.anon_role.name if cfg.anon_role else None
    resmap = canary.build_resource_map(endpoints)

    # caches
    victim_cache: dict[tuple, Any] = {}
    anon_cache: dict[str, Any] = {}
    base_cache: dict[tuple, Any] = {}      # (attacker, endpoint sig) -> base response

    async def send(ident: Identity, method, url, body, extra_headers=None, transform=None):
        ok, _ = scope.allowed(method, url)
        if not ok:
            return None
        req = Request(method, url)
        if isinstance(body, (dict, list)):
            req.json = body
        try:
            async with limiter:
                return await ident.send_variant(req, extra_headers, transform)
        except Exception:
            return None

    count = 0
    confirmed_fps: set[str] = set()   # skip a root cause once confirmed by any pair
    deferred_mut: list = []           # mutations run in a second pass, after read-only
    try:
        for ep in endpoints:
            for attacker_role, victim_role in cfg.attack_pairs():
                attacker = idents[attacker_role.name]
                victim = idents[victim_role.name]
                victim_vals = _owned_values_by_type(store, victim_role.name)
                attacker_principal = _principal_of(store, attacker_role.name)
                prov = build_provider(attacker_role, cfg.target)
                token = getattr(prov, "token", None) or getattr(
                    getattr(attacker, "provider", None), "_token", None)
                attacker_is_jwt = bool(token and jwt_tools.looks_like_jwt(token))
                tamper_fn = (lambda t: jwt_tools.tamper_elevate_claim(
                    t, jwt_tools.DEFAULT_ELEVATIONS)[1]
                    if jwt_tools.tamper_elevate_claim(t, jwt_tools.DEFAULT_ELEVATIONS) else None) \
                    if attacker_is_jwt else None

                # attacker's base response to this endpoint (cached) gates
                # bypass/jwt_tamper variants: only escalate where we're denied.
                bkey = (attacker_role.name, ep.signature())
                if bkey not in base_cache:
                    bm, bu, bb, bh = ep.fill()
                    base_cache[bkey] = await send(attacker, bm, bu, bb)
                base_resp = base_cache[bkey]
                base_denied = (base_resp is None or base_resp.status in (401, 403, 404)
                               or diff.is_denied_body(base_resp.text))

                variants = mutators.build_variants(
                    ep, {"level": attacker_role.level, "tenant": attacker_role.tenant},
                    {"level": victim_role.level, "tenant": victim_role.tenant},
                    victim_vals, attacker_principal, attacker_is_jwt, tamper_fn,
                    base_denied=base_denied)

                # a plain collection POST is a *create* — doing it as yourself is
                # legitimate, not BAC. Only item writes (PUT/PATCH/DELETE on an id)
                # or nested writes are attackable mutations.
                ep_is_create = (ep.method == "POST"
                                and not any(s.loc == "path" for s in ep.slots))
                for v in variants:
                    if v.mutating and not cfg.mutations.enabled:
                        continue  # safe mode: skip all state-changing variants
                    if v.mutating and ep_is_create:
                        continue  # creating your own object is not a finding
                    fp = _fingerprint(ep, v.label, v.boundary)
                    if v.mutating:
                        # defer ALL mutations until read-only tests finish, so a
                        # confirmed state change can't contaminate other tests.
                        deferred_mut.append((ep, v, attacker, victim, attacker_role,
                                             victim_role, fp))
                        continue
                    if fp in confirmed_fps:
                        continue  # root cause already confirmed by an earlier pair
                    verdict = await _eval_variant(
                        cfg, store, scope, limiter, send, ep, v, attacker, victim,
                        attacker_role, victim_role, idents.get(anon_name),
                        victim_cache, anon_cache, attacker_principal, fp)
                    if verdict == "confirmed":
                        confirmed_fps.add(fp)
                    count += 1

        # second pass: mutations (canary engine), after all read-only tests
        for ep, v, attacker, victim, attacker_role, victim_role, fp in deferred_mut:
            if fp in confirmed_fps:
                continue
            victim_principal = _principal_of(store, victim_role.name)
            attacker_principal = _principal_of(store, attacker_role.name)
            verdict = await _eval_mutation(
                store, send, ep, v, attacker, victim, attacker_role,
                victim_role, resmap, attacker_principal, victim_principal, fp)
            if verdict == "confirmed":
                confirmed_fps.add(fp)
            count += 1

        # CORS access-control check (once, with the first authed identity). A
        # reflected-origin+credentials policy is usually site-wide, so collapse
        # all affected endpoints into ONE finding keyed to the policy (origin).
        authed = [r for r in cfg.roles if not r.is_anonymous]
        if authed:
            cors_findings = await cors.check_cors(send, idents[authed[0].name],
                                                  endpoints, scope)
            if cors_findings:
                sample = cors_findings[0]
                fp = "bac-cors-" + _bhash("POLICY", sample["acao"], None)
                affected = [c["url"] for c in cors_findings]
                store.upsert_finding(
                    fp, "confirmed", 0.8, "CWE-942", "unauth", "any-origin", "-", None,
                    f"permissive CORS (reflects Origin + credentials) on {len(affected)} endpoint(s)",
                    {"boundary_principal": "any web origin",
                     "intended_control": "CORS origin allowlist",
                     "crossed_boundary": "unauth",
                     "affected": "authenticated user (cross-origin read of their data)",
                     "observed_result": f"reflects Origin ({sample['acao']}) with "
                                        f"Access-Control-Allow-Credentials: true on "
                                        f"{len(affected)} endpoint(s), e.g. {affected[:3]}",
                     "variant": "cors_reflect", "note": "any site can read authed responses",
                     "attacker_status": 200, "victim_status": None, "anon_status": None,
                     "control_status": None, "sim_victim": 0.0, "sim_control": 0.0,
                     "markers": [], "affected_endpoints": affected,
                     "sample": {"method": "GET", "url": sample["url"],
                                "headers": {"Origin": cors.EVIL_ORIGIN}}},
                    None)
    finally:
        await asyncio.gather(*(i.aclose() for i in idents.values()))
    store.set_meta("test_done", "1")
    # report how many real candidates
    cands = store.db.execute(
        "SELECT COUNT(*) c FROM findings WHERE verdict != 'rejected'").fetchone()["c"]
    return cands


async def _eval_mutation(store, send, ep, v, attacker, victim, attacker_role,
                         victim_role, resmap, attacker_principal, victim_principal, fp):
    """Confirm a state-changing variant via the canary engine (safe read-back)."""
    result = await canary.run_canary(send, ep, v, attacker, victim, resmap,
                                     attacker_principal, victim_principal)
    mutation_confirmed = result.confirmed if result else None
    detail_note = result.detail if result else "no safe create/read-back lifecycle found"
    sig = Signals(
        variant=v.label, boundary=v.boundary, cwe=v.cwe,
        attacker_status=200 if (result and result.confirmed) else 0,
        victim_status=None, anon_status=None, control_status=None,
        sim_victim=0.0, sim_anon=0.0, sim_control=0.0, markers_found=[],
        attacker_denied_body=False, attacker_len=10,
        mutating=True, mutation_confirmed=mutation_confirmed,
    )
    verdict, sc, cwe, rationale = score(sig)
    if verdict == "rejected" and sc < 0.2:
        return verdict
    aid = store.log_attempt(ep.db_id, attacker_role.name, victim_role.name, v.label,
                            v.method, v.url, json.dumps(v.body) if v.body else None,
                            sig.attacker_status, detail_note,
                            {**sig.__dict__, "canary": result.evidence if result else {}}, None)
    detail = {
        "boundary_principal": attacker_role.name,
        "intended_control": "authorization on " + ep.signature(),
        "crossed_boundary": v.boundary, "affected": victim_role.name,
        "observed_result": f"{rationale} — {detail_note}",
        "variant": v.label, "note": v.note,
        "attacker_status": sig.attacker_status, "victim_status": None,
        "anon_status": None, "control_status": None,
        "sim_victim": 0.0, "sim_control": 0.0, "markers": [],
        "canary_evidence": result.evidence if result else {},
        "sample": {"method": v.method, "url": v.url, "body": v.body, "headers": v.extra_headers},
    }
    store.upsert_finding(fp, verdict, sc, cwe, v.boundary, attacker_role.name,
                         victim_role.name, ep.db_id,
                         f"{v.label} on {ep.signature()} ({attacker_role.name}->{victim_role.name})",
                         detail, aid)
    return verdict


async def _eval_variant(cfg, store, scope, limiter, send, ep, v, attacker, victim,
                        attacker_role, victim_role, anon_ident, victim_cache,
                        anon_cache, attacker_principal, fp):
    # attacker request
    a = await send(attacker, v.method, v.url, v.body, v.extra_headers, v.token_transform)
    if a is None:
        return None

    # victim baseline: same rebuilt request as the victim
    vkey = (victim_role.name, _bhash(v.method, v.url, v.body))
    if vkey not in victim_cache:
        victim_cache[vkey] = await send(victim, v.method, v.url, v.body, v.extra_headers)
    vb = victim_cache[vkey]

    # anon baseline
    akey = _bhash(v.method, v.url, v.body)
    if anon_ident is not None:
        if akey not in anon_cache:
            anon_cache[akey] = await send(anon_ident, v.method, v.url, v.body, v.extra_headers)
        an = anon_cache[akey]
    else:
        an = None

    # control: attacker sends with injected victim values replaced by bogus ids
    control_resp = None
    if v.injected:
        ctrl_url = v.url
        ctrl_body = json.loads(json.dumps(v.body)) if v.body else v.body
        for inj in v.injected:
            bogus = _random_control_value(classify(str(inj)) or "slug")
            ctrl_url = ctrl_url.replace(str(inj), bogus)
            if isinstance(ctrl_body, dict):
                ctrl_body = json.loads(json.dumps(ctrl_body).replace(str(inj), bogus))
        ctrl_headers = {k: (_random_control_value(classify(str(val)) or "slug")
                            if val in v.injected else val)
                        for k, val in (v.extra_headers or {}).items()}
        control_resp = await send(attacker, v.method, ctrl_url, ctrl_body, ctrl_headers)

    # attacker-self baseline for vertical variants: the LEGITIMATE path/token
    self_status = None
    self_denied = False
    self_sim = 0.0
    if v.label in ("jwt_tamper",):
        # normal token, same endpoint (no tamper)
        self_r = await send(attacker, v.method, v.url, v.body, v.extra_headers)
        if self_r:
            self_status = self_r.status
            self_denied = self_r.status in (401, 403) or diff.is_denied_body(self_r.text)
            self_sim = diff.similarity(a.text, self_r.text)
    elif v.label in ("bypass_path", "bypass_verb"):
        # the un-mutated base request as the attacker
        base_m, base_u, base_b, base_h = ep.fill()
        self_r = await send(attacker, base_m, base_u, base_b)
        if self_r:
            self_status = self_r.status
            self_denied = self_r.status in (401, 403, 404) or diff.is_denied_body(self_r.text)
            self_sim = diff.similarity(a.text, self_r.text)

    markers = _victim_markers(store, victim_role.name, v.injected)
    markers_found = diff.find_markers(a.text, markers)

    sig = Signals(
        variant=v.label, boundary=v.boundary, cwe=v.cwe,
        attacker_status=a.status,
        victim_status=vb.status if vb else None,
        anon_status=an.status if an else None,
        control_status=control_resp.status if control_resp else None,
        sim_victim=diff.similarity(a.text, vb.text) if vb else 0.0,
        sim_anon=diff.similarity(a.text, an.text) if an else 0.0,
        sim_control=diff.similarity(a.text, control_resp.text) if control_resp else 0.0,
        markers_found=markers_found,
        attacker_denied_body=diff.is_denied_body(a.text),
        attacker_len=diff.body_len(a.text),
        mutating=v.mutating,
        self_status=self_status, self_denied=self_denied, self_sim=self_sim,
    )
    verdict, sc, cwe, rationale = score(sig)
    if verdict == "rejected" and sc < 0.2:
        return verdict  # don't persist obvious rejects (keep the store lean)

    rid = store.log_request(attacker_role.name, v.method, v.url, v.extra_headers or {},
                            json.dumps(v.body) if v.body else None, a.status, {},
                            a.text, a.content_type, a.elapsed_ms, "replay")
    aid = store.log_attempt(ep.db_id, attacker_role.name, victim_role.name, v.label,
                            v.method, v.url, json.dumps(v.body) if v.body else None,
                            a.status, a.text, sig.__dict__, rid)
    detail = {
        "boundary_principal": attacker_role.name,
        "intended_control": "authorization on " + ep.signature(),
        "crossed_boundary": v.boundary,
        "affected": victim_role.name,
        "observed_result": rationale,
        "variant": v.label, "note": v.note,
        "attacker_status": a.status, "victim_status": sig.victim_status,
        "anon_status": sig.anon_status, "control_status": sig.control_status,
        "sim_victim": round(sig.sim_victim, 3), "sim_control": round(sig.sim_control, 3),
        "markers": markers_found[:3],
        "sample": {"method": v.method, "url": v.url, "body": v.body,
                   "headers": v.extra_headers},
    }
    store.upsert_finding(fp, verdict, sc, cwe, v.boundary, attacker_role.name,
                         victim_role.name, ep.db_id,
                         f"{v.label} on {ep.signature()} ({attacker_role.name}->{victim_role.name})",
                         detail, aid)
    return verdict
