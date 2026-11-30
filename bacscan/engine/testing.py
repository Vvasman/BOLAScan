"""run_test: rebuild + replay cross-identity requests and score candidates.

For each endpoint and each (attacker, victim) pair, build attack variants with
the victim's harvested ids, send them as the attacker, and compare the attacker's
response to three baselines:
  * victim's private response to the SAME rebuilt request (what the object really is)
  * the anonymous response (is it just public?)
  * a bogus-id control sent by the attacker, rebuilt STRUCTURALLY (did the id
    actually matter, or is this a /me-style endpoint that ignores the id?)
Signals go to scoring.score() -> (verdict, score). Findings carry a stable
fingerprint keyed to the root cause, so re-runs and multiple pairs dedupe.

All I/O goes through a SessionGuard: it keeps each identity's session alive
(re-login on expiry), handles 429/5xx, and records a per-identity outcome tally so
a degraded scan is visible in the report instead of looking clean. Read-only tests
run first with bounded concurrency; state-changing tests run second, serially,
through the journaled canary engine.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import uuid as uuidlib
from typing import Any, Optional

from ..auth.factory import build_identity
from ..auth import jwt_tools
from ..config import ScanConfig, Role
from ..model.endpoint import Endpoint
from ..model.templating import classify
from ..model.values import value_context
from ..scope import RateLimiter, Scope
from ..store import Store
from . import canary, cors, diff, mutators
from .scoring import Signals, score
from .session import SessionGuard, current_token, pick_health_urls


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


def _value_contexts(store: Store, role: str) -> dict[str, set[str]]:
    """value -> resource words it was harvested under (for slot affinity)."""
    ctx: dict[str, set[str]] = {}
    rows = store.db.execute(
        "SELECT value, source_endpoint, json_path FROM values_ WHERE owner_role=?",
        (role,)).fetchall()
    for r in rows:
        ctx.setdefault(r["value"], set())
        ctx[r["value"]] |= value_context(r["source_endpoint"] or "", r["json_path"] or "")
    return ctx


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


def _random_control_value(vtype: Optional[str]) -> str:
    if vtype == "int":
        return "99990001"
    if vtype == "uuid":
        return str(uuidlib.uuid4())
    if vtype == "objectid":
        return "0" * 24
    return "bacscan-nonexistent-" + uuidlib.uuid4().hex[:8]


def run_test(cfg: ScanConfig, idents: Optional[dict] = None) -> int:
    return asyncio.run(_run_test_async(cfg, idents))


async def _run_test_async(cfg: ScanConfig, idents: Optional[dict] = None) -> int:
    store = Store.latest(target=cfg.target)
    scope = Scope(cfg)
    limiter = RateLimiter(cfg.rate.rps, cfg.rate.concurrency)
    # idents may be shared across phases so a single-use rotating refresh token is
    # consumed once in-process; when borrowed, the caller owns closing them.
    borrowed = idents is not None
    if idents is None:
        idents = {r.name: build_identity(r, cfg.target, cfg.rate.timeout) for r in cfg.roles}
    for ident in idents.values():
        await ident.ensure_ready()

    # fresh findings/attempts/coverage for this test pass (re-runnable in one db)
    for t in ("findings", "attempts", "coverage"):
        store.db.execute(f"DELETE FROM {t}")
    store.db.execute("DELETE FROM outcomes")
    store.db.commit()

    endpoints = store.load_endpoints()
    anon_name = cfg.anon_role.name if cfg.anon_role else None
    resmap = canary.build_resource_map(endpoints)
    self_reads = _self_read_urls(store, cfg)
    guard = SessionGuard(store, scope, limiter, pick_health_urls(store, cfg))
    send = guard.send

    # caches
    victim_cache: dict[tuple, Any] = {}
    anon_cache: dict[str, Any] = {}
    base_cache: dict[tuple, Any] = {}      # (attacker, endpoint sig) -> base response

    confirmed_fps: set[str] = set()
    deferred_mut: list = []
    cov: list[tuple] = []   # buffered coverage rows
    sem = asyncio.Semaphore(max(1, cfg.rate.concurrency))

    async def process_pair(ep: Endpoint, attacker_role: Role, victim_role: Role):
        attacker = idents[attacker_role.name]
        victim = idents[victim_role.name]
        victim_vals = _owned_values_by_type(store, victim_role.name)
        victim_ctx = _value_contexts(store, victim_role.name)
        attacker_principal = _principal_of(store, attacker_role.name)
        token = current_token(attacker)
        attacker_is_jwt = bool(token and jwt_tools.looks_like_jwt(token))
        tamper_fns = jwt_tools.all_tamper_variants(token) if attacker_is_jwt else []
        tamper_fns = [(lbl, (lambda t, _l=lbl: _apply_tamper(t, _l))) for lbl, _ in tamper_fns]

        # Base-response probe (gates escalation variants to where the attacker is
        # denied). NEVER send it for a write method — that would fire a state change
        # during the read-only phase. For write endpoints assume denied (escalation
        # variants on them are mutating and handled by the canary engine anyway).
        read_like0 = mutators.is_read_like(ep, cfg.discovery.read_only_posts)
        if ep.method in ("GET", "HEAD") or read_like0:
            bkey = (attacker_role.name, ep.signature())
            if bkey not in base_cache:
                bm, bu, bb, bh = ep.fill()
                base_cache[bkey] = await send(attacker, bm, bu, bb)
            base_resp = base_cache[bkey]
            base_denied = (base_resp is None or base_resp.status in (401, 403, 404)
                           or diff.is_denied_body(base_resp.text))
        else:
            base_denied = True

        read_like = read_like0
        variants = mutators.build_variants(
            ep, {"level": attacker_role.level, "tenant": attacker_role.tenant},
            {"level": victim_role.level, "tenant": victim_role.tenant},
            victim_vals, attacker_principal, attacker_is_jwt, tamper_fns,
            base_denied=base_denied, value_ctx=victim_ctx, read_like=read_like)

        # a plain collection POST done as yourself is a legitimate create, not BAC
        ep_is_create = (ep.method == "POST" and not read_like
                        and not any(s.loc == "path" for s in ep.slots))
        for v in variants:
            if v.mutating and not cfg.mutations.enabled:
                cov.append((ep.signature(), attacker_role.name, victim_role.name,
                            v.label, "skipped", "mutating; --allow-mutations off"))
                continue
            if v.mutating and ep_is_create and v.label != "mass_assign_create":
                cov.append((ep.signature(), attacker_role.name, victim_role.name,
                            v.label, "skipped", "self-create (not a boundary)"))
                continue
            fp = _fingerprint(ep, v.label, v.boundary)
            if v.mutating:
                deferred_mut.append((ep, v, attacker, victim, attacker_role,
                                     victim_role, fp))
                continue
            if fp in confirmed_fps:
                store.add_affected_pair(fp, attacker_role.name, victim_role.name)
                cov.append((ep.signature(), attacker_role.name, victim_role.name,
                            v.label, "tested", "root cause already confirmed"))
                continue
            verdict = await _eval_variant(
                cfg, store, scope, send, ep, v, attacker, victim,
                attacker_role, victim_role, idents.get(anon_name),
                victim_cache, anon_cache, attacker_principal, fp)
            cov.append((ep.signature(), attacker_role.name, victim_role.name,
                        v.label, "tested" if verdict is not None else "error",
                        verdict or "no attacker response"))
            if verdict == "confirmed":
                confirmed_fps.add(fp)

    done_jobs = 0

    skipped_jobs = 0

    def session_gone(*names: str) -> list[str]:
        """Roles among `names` whose session can't be recovered. Verdicts from a dead
        session are noise, so work involving them stops instead of looking clean."""
        gone = [n for n in names if guard.is_lost(idents[n])]
        if gone:
            store.set_meta("degraded", "1")
            store.set_meta("session_lost", ",".join(sorted(gone)))
        return gone

    async def guarded(ep, a, vrole):
        nonlocal done_jobs, skipped_jobs
        res = None
        async with sem:
            gone = session_gone(a.name, vrole.name)
            if gone:
                if not skipped_jobs:
                    log(f"test: ⚠ STOPPING jobs for {', '.join(gone)}: session lost and "
                        f"refresh refused")
                skipped_jobs += 1
                cov.append((ep.signature(), a.name, vrole.name, "*", "skipped",
                            f"session lost: {', '.join(gone)}"))
            else:
                res = await process_pair(ep, a, vrole)
        done_jobs += 1
        if done_jobs % max(1, total // 20) == 0 or done_jobs == total:
            report_progress()
        return res

    def report_progress():
        cand = store.db.execute(
            "SELECT COUNT(*) c FROM findings WHERE verdict!='rejected'").fetchone()["c"]
        lost = store.db.execute(
            "SELECT COALESCE(SUM(n),0) c FROM outcomes WHERE outcome='auth_lost'").fetchone()["c"]
        log(f"test: {done_jobs}/{total} pair-jobs · {cand} candidate finding(s)"
            + (f" · ⚠ {lost} sends lost to dead sessions" if lost else ""))

    try:
        from ..log import log
        pairs = cfg.attack_pairs()
        tasks = [guarded(ep, a, vrole)
                 for ep in endpoints for a, vrole in pairs]
        total = len(tasks)
        log(f"test: {len(endpoints)} endpoints × {len(pairs)} attack-pairs "
            f"= {total} pair-jobs")
        for i in range(0, len(tasks), 200):   # bound outstanding tasks
            await asyncio.gather(*tasks[i:i + 200])

        # second pass: mutations (canary engine), serially (state changes mustn't race)
        for ep, v, attacker, victim, attacker_role, victim_role, fp in deferred_mut:
            if fp in confirmed_fps:
                store.add_affected_pair(fp, attacker_role.name, victim_role.name)
                continue
            gone = session_gone(attacker_role.name, victim_role.name)
            if gone:
                cov.append((ep.signature(), attacker_role.name, victim_role.name,
                            v.label, "skipped", f"session lost: {', '.join(gone)}"))
                continue
            victim_principal = _principal_of(store, victim_role.name)
            attacker_principal = _principal_of(store, attacker_role.name)
            verdict = await _eval_mutation(
                store, send, ep, v, attacker, victim, attacker_role,
                victim_role, resmap, attacker_principal, victim_principal, fp, self_reads)
            cov.append((ep.signature(), attacker_role.name, victim_role.name,
                        v.label, "tested" if verdict else "skipped",
                        verdict or "no safe canary lifecycle"))
            if verdict == "confirmed":
                confirmed_fps.add(fp)

        await _cors_check(cfg, store, scope, send, idents, endpoints)
    finally:
        for row in cov:
            store.log_coverage(*row)
        store.commit()
        if not borrowed:
            await asyncio.gather(*(i.aclose() for i in idents.values()))
    if skipped_jobs:
        log(f"test: ⚠ {skipped_jobs}/{total} pair-jobs NOT tested (session lost)")
    store.set_meta("test_done", "1")
    cands = store.db.execute(
        "SELECT COUNT(*) c FROM findings WHERE verdict != 'rejected'").fetchone()["c"]
    return cands


def _apply_tamper(token: str, label: str) -> Optional[str]:
    for lbl, tok in jwt_tools.all_tamper_variants(token):
        if lbl == label:
            return tok
    return None


def _self_read_urls(store: Store, cfg: ScanConfig) -> dict[str, list[str]]:
    """Per role, GET self-endpoints that returned 2xx — independent read-backs for
    verifying a mass-assignment actually changed the caller's own state."""
    import re
    out: dict[str, list[str]] = {}
    self_re = re.compile(r"/(me|whoami|profile|account|self|current)(/|$|\?)", re.I)
    for role in cfg.authed_roles():
        rows = store.db.execute(
            "SELECT DISTINCT url FROM requests WHERE role=? AND method='GET' AND "
            "status BETWEEN 200 AND 299", (role.name,)).fetchall()
        out[role.name] = [r["url"] for r in rows if self_re.search(r["url"])]
    return out


async def _cors_check(cfg, store, scope, send, idents, endpoints):
    authed = [r for r in cfg.roles if not r.is_anonymous]
    if not authed:
        return
    cors_findings = await cors.check_cors(send, idents[authed[0].name], endpoints, scope)
    if not cors_findings:
        return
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


async def _eval_mutation(store, send, ep, v, attacker, victim, attacker_role,
                         victim_role, resmap, attacker_principal, victim_principal, fp,
                         self_reads):
    """Confirm a state-changing variant via the journaled canary engine."""
    result = await canary.run_canary(send, ep, v, attacker, victim, resmap,
                                     attacker_principal, victim_principal, store=store,
                                     self_reads=self_reads.get(attacker_role.name, []))
    mutation_confirmed = result.confirmed if result else None
    detail_note = result.detail if result else "no safe create/read-back lifecycle found"
    sig = Signals(
        variant=v.label, boundary=v.boundary, cwe=v.cwe,
        attacker_status=(result.attack_status or 0) if result else 0,
        victim_status=None, anon_status=None, control_status=None,
        sim_victim=0.0, sim_anon=0.0, sim_control=0.0, markers_found=[],
        attacker_denied_body=False, attacker_len=10,
        mutating=True, mutation_confirmed=mutation_confirmed,
    )
    verdict, sc, cwe, rationale = score(sig)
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
        "restore_failed": bool(result and result.restore_failed),
        "sample": {"method": v.method, "url": v.url, "body": v.body, "headers": v.extra_headers},
    }
    store.upsert_finding(fp, verdict, sc, cwe, v.boundary, attacker_role.name,
                         victim_role.name, ep.db_id,
                         f"{v.label} on {ep.signature()} ({attacker_role.name}->{victim_role.name})",
                         detail, aid)
    return verdict


async def _eval_variant(cfg, store, scope, send, ep, v, attacker, victim,
                        attacker_role, victim_role, anon_ident, victim_cache,
                        anon_cache, attacker_principal, fp):
    a = await send(attacker, v.method, v.url, v.body, v.extra_headers, v.token_transform)
    if a is None:
        return None

    vkey = (victim_role.name, _bhash(v.method, v.url, v.body))
    if vkey not in victim_cache:
        victim_cache[vkey] = await send(victim, v.method, v.url, v.body, v.extra_headers)
    vb = victim_cache[vkey]

    akey = _bhash(v.method, v.url, v.body)
    if anon_ident is not None:
        if akey not in anon_cache:
            anon_cache[akey] = await send(anon_ident, v.method, v.url, v.body, v.extra_headers)
        an = anon_cache[akey]
    else:
        an = None

    # control: STRUCTURAL rebuild with bogus ids in the same slots (never a string
    # replace, which would corrupt the host/port and silently void the control)
    control_resp = None
    if v.injected and v.rebuild is not None:
        repl = {str(inj): _random_control_value(classify(str(inj))) for inj in v.injected}
        try:
            cu, cb, ch = v.rebuild(repl)
            control_resp = await send(attacker, v.method, cu, cb, ch)
        except Exception:
            control_resp = None

    # attacker-self baseline for vertical variants: the LEGITIMATE path/token
    self_status = None
    self_denied = False
    self_sim = 0.0
    if v.label == "jwt_tamper":
        self_r = await send(attacker, v.method, v.url, v.body, v.extra_headers)
        if self_r:
            self_status = self_r.status
            self_denied = self_r.status in (401, 403) or diff.is_denied_body(self_r.text)
            self_sim = diff.similarity(a.text, self_r.text)
    elif v.label in ("bypass_path", "bypass_verb", "bypass_header"):
        base_m, base_u, base_b, base_h = ep.fill()
        self_r = await send(attacker, base_m, base_u, base_b)
        if self_r:
            self_status = self_r.status
            self_denied = self_r.status in (401, 403, 404) or diff.is_denied_body(self_r.text)
            self_sim = diff.similarity(a.text, self_r.text)

    markers = _victim_markers(store, victim_role.name, v.injected)
    markers_found = diff.find_markers(a.text, markers)
    # a marker is victim-specific only if it is NOT in the control or anon response
    control_markers = diff.find_markers(control_resp.text if control_resp else "", markers)
    anon_markers = diff.find_markers(an.text if an else "", markers)
    shared = set(control_markers) | set(anon_markers)
    markers_unique = [m for m in markers_found if m not in shared]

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
        markers_unique=markers_unique,
        attacker_denied_body=diff.is_denied_body(a.text),
        attacker_len=diff.body_len(a.text),
        mutating=v.mutating,
        self_status=self_status, self_denied=self_denied, self_sim=self_sim,
        ctx_match=getattr(v, "ctx_match", True),
    )
    verdict, sc, cwe, rationale = score(sig)
    if verdict == "rejected" and sc < 0.2:
        return verdict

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
        "markers": markers_unique[:3],
        "attempt_id": aid,
        "sample": {"method": v.method, "url": v.url, "body": v.body,
                   "headers": v.extra_headers},
    }
    store.upsert_finding(fp, verdict, sc, cwe, v.boundary, attacker_role.name,
                         victim_role.name, ep.db_id,
                         f"{v.label} on {ep.signature()} ({attacker_role.name}->{victim_role.name})",
                         detail, aid)
    return verdict
