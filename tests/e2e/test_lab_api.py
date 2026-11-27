"""End-to-end: run the full pipeline against a fresh lab_api and assert that
every planted vulnerability is confirmed (recall) and no negative control is
flagged (precision), per labs/ground_truth/lab_api.yaml.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from bacscan.authcheck import analyse, run_auth_check
from bacscan.config import ScanConfig
from bacscan.engine.harvest import run_harvest
from bacscan.engine.testing import run_test
from bacscan.pipeline import run_discover
from bacscan.store import Store

ROOT = Path(__file__).resolve().parents[2]
GT = yaml.safe_load((ROOT / "labs/ground_truth/lab_api.yaml").read_text())


def _cfg(base: str) -> ScanConfig:
    return ScanConfig.model_validate({
        "target": base,
        "scope": {"origins": [base]},
        "rate": {"rps": 60, "concurrency": 10},
        "discovery": {"use_browser": False},
        "mutations": {"enabled": True},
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


import asyncio


def test_full_scan_recall_and_precision(lab_api):
    cfg = _cfg(lab_api)

    # auth-check must pass and roles must be distinct
    checks = asyncio.run(run_auth_check(cfg))
    ok, problems = analyse(checks)
    assert ok, f"auth-check failed: {problems}"

    asyncio.run(run_discover(cfg))
    run_harvest(cfg)
    run_test(cfg)

    store = Store.latest()
    confirmed = [r["title"] for r in store.db.execute(
        "SELECT title FROM findings WHERE verdict='confirmed'").fetchall()]
    blob = " ".join(confirmed)

    missing = [m for m in GT["must_find"] if m not in blob]
    false_pos = [m for m in GT["must_not_flag"] if m in blob]

    assert not missing, f"RECALL miss — not confirmed: {missing}\nconfirmed={confirmed}"
    assert not false_pos, f"PRECISION fail — control flagged: {false_pos}"


def test_findings_have_boundary_and_result(lab_api):
    """Every confirmed finding must carry the full boundary-and-result structure."""
    import json
    store = Store.latest()
    rows = store.db.execute(
        "SELECT detail FROM findings WHERE verdict='confirmed'").fetchall()
    assert rows, "expected confirmed findings from the previous test"
    for r in rows:
        d = json.loads(r["detail"])
        for key in ("boundary_principal", "crossed_boundary", "affected", "observed_result"):
            assert d.get(key), f"confirmed finding missing {key}: {d.get('variant')}"
