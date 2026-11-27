"""End-to-end: run the full pipeline against a fresh lab_api and assert, STRUCTURALLY,
that every planted vulnerability is confirmed with the right class (recall) and no
negative control is confirmed (precision), per labs/ground_truth/lab_api.yaml.

Also proves the hardening safety + honesty claims:
  * read-only mode sends ZERO state-changing requests to the target;
  * mutations are all restored (no pending journal rows) after a scan;
  * a 429-returning target does not silently suppress findings;
  * the report carries a coverage section.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import yaml

from bacscan.authcheck import analyse, run_auth_check
from bacscan.config import ScanConfig
from bacscan.engine.harvest import run_harvest
from bacscan.engine.testing import run_test
from bacscan.pipeline import run_discover
from bacscan.store import Store

ROOT = Path(__file__).resolve().parents[2]
GT = yaml.safe_load((ROOT / "labs/ground_truth/lab_api.yaml").read_text())


def _cfg(base: str, mutations: bool) -> ScanConfig:
    return ScanConfig.model_validate({
        "target": base,
        "scope": {"origins": [base]},
        "rate": {"rps": 60, "concurrency": 10},
        "discovery": {"use_browser": False, "read_only_posts": ["POST /api/search"]},
        "mutations": {"enabled": mutations},
        "roles": [
            {"name": "admin", "level": 100, "tenant": "t1",
             "auth": {"type": "login_flow", "kind": "json", "url": "/api/login",
                      "payload": {"username": "admin", "password": "admin-pw"},
                      "token_json_path": "token"}},
            {"name": "alice", "level": 10, "tenant": "t1",
             "auth": {"type": "login_flow", "kind": "json", "url": "/api/login",
                      "payload": {"username": "alice", "password": "alice-pw"},
                      "token_json_path": "token"}},
            {"name": "bob", "level": 10, "tenant": "t2",
             "auth": {"type": "login_flow", "kind": "json", "url": "/api/login",
                      "payload": {"username": "bob", "password": "bob-pw"},
                      "token_json_path": "token"}},
            {"name": "anon", "level": 0},
        ],
    })


def _confirmed(store) -> list[dict]:
    out = []
    for r in store.db.execute("SELECT title, detail FROM findings WHERE verdict='confirmed'"):
        d = json.loads(r["detail"] or "{}")
        out.append({"title": r["title"], "variant": d.get("variant", ""),
                    "method": (d.get("sample") or {}).get("method")})
    return out


def _title_method(title: str) -> str:
    # titles look like "<variant> on <METHOD /tmpl> (a->b)"
    for m in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        if f" {m} " in f" {title} ":
            return m
    return ""


def _matches(find: dict, spec: dict) -> bool:
    if spec["path"] not in find["title"]:
        return False
    if spec.get("method"):
        tm = find["method"] or _title_method(find["title"])
        if tm != spec["method"]:
            return False
    if spec.get("family"):
        if find["variant"] not in spec["family"]:
            return False
    return True


def test_full_scan_recall_and_precision(lab_api):
    cfg = _cfg(lab_api, mutations=True)

    checks = asyncio.run(run_auth_check(cfg))
    ok, problems = analyse(checks)
    assert ok, f"auth-check failed: {problems}"

    # reset the lab request log so we can audit exactly what the scanner sent
    httpx.post(lab_api + "/__reset", json={}, timeout=5)

    asyncio.run(run_discover(cfg))
    run_harvest(cfg)
    run_test(cfg)

    store = Store.latest()
    confirmed = _confirmed(store)

    missing = [g["id"] for g in GT["must_find"]
               if not any(_matches(f, g) for f in confirmed)]
    false_pos = [g["id"] for g in GT["must_not_flag"]
                 if any(_matches(f, {**g, "family": None}) for f in confirmed)]

    assert not missing, f"RECALL miss — not confirmed: {missing}\nconfirmed={confirmed}"
    assert not false_pos, f"PRECISION fail — control confirmed: {false_pos}\nconfirmed={confirmed}"

    # journal: every mutation we made must be restored (nothing left pending/failed)
    pending = store.mutations(("pending", "failed", "orphaned"))
    unresolved = [dict(m) for m in pending if m["kind"] != "canary_create"
                  or m["state"] != "orphaned"]
    assert not [m for m in pending if m["state"] in ("pending", "failed")], \
        f"unrestored mutations: {[dict(m) for m in pending]}"


def test_read_only_mode_sends_no_writes(lab_api):
    """The P0 safety guarantee: without --allow-mutations the scanner must never
    send a state-changing request to the target."""
    cfg = _cfg(lab_api, mutations=False)
    httpx.post(lab_api + "/__reset", json={}, timeout=5)
    asyncio.run(run_discover(cfg))
    run_harvest(cfg)
    run_test(cfg)

    log = httpx.get(lab_api + "/__log", timeout=5).json()
    # Allowed non-GETs: login (authentication) and declared read-only POSTs
    # (search / GraphQL queries are reads). Everything else is a real write and
    # must NOT have been sent.
    def _allowed(w):
        p = w["path"].rstrip("/").split(";")[0].split(".json")[0].rstrip(".")
        p = p.replace("\x00", "")
        return (p in ("/api/login",)
                or p.rstrip("/").endswith("/api/search")
                or p.rstrip("/").lower().endswith("/search")
                or "graphql" in p)
    offending = [w for w in log["writes"] if not _allowed(w)]
    assert not offending, f"read-only scan sent real writes: {offending[:20]}"


def test_scan_survives_rate_limiting(lab_api):
    """A 429-throttled target must not silently suppress findings (the SessionGuard
    backoff). We re-run read-only with rate limiting on and still find the core IDORs."""
    cfg = _cfg(lab_api, mutations=False)
    httpx.post(lab_api + "/__reset", json={"rate_limit": True, "every": 12}, timeout=5)
    asyncio.run(run_discover(cfg))
    run_harvest(cfg)
    run_test(cfg)
    httpx.post(lab_api + "/__reset", json={}, timeout=5)   # turn throttling back off

    store = Store.latest()
    confirmed = _confirmed(store)
    # throttling must have actually happened AND been handled (not silently eaten)
    rl = store.db.execute(
        "SELECT COALESCE(SUM(n),0) n FROM outcomes WHERE outcome='rate_limited'").fetchone()["n"]
    assert rl > 0, "expected the 429s to register as rate_limited outcomes"
    # the signature read IDORs still surface despite throttling (not suppressed)
    for gid in ("idor-int", "idor-uuid"):
        spec = next(g for g in GT["must_find"] if g["id"] == gid)
        assert any(_matches(f, spec) for f in confirmed), \
            f"{gid} lost under rate limiting; confirmed={[f['title'] for f in confirmed]}"


def test_findings_have_boundary_and_result(lab_api):
    """Every confirmed finding must carry the full boundary-and-result structure."""
    store = Store.latest()
    rows = store.db.execute(
        "SELECT detail FROM findings WHERE verdict='confirmed'").fetchall()
    assert rows, "expected confirmed findings from a previous test"
    for r in rows:
        d = json.loads(r["detail"])
        for key in ("boundary_principal", "crossed_boundary", "affected", "observed_result"):
            assert d.get(key), f"confirmed finding missing {key}: {d.get('variant')}"


def test_report_has_coverage_section(lab_api):
    from bacscan.report.render import render_report
    md = render_report(fmt="md", min_score=0.3)
    assert "## Coverage" in md
    assert "Endpoints tested" in md
