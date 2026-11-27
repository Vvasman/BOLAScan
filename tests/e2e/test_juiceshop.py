"""Optional e2e against OWASP Juice Shop. Skips unless a Juice Shop instance is
reachable at JUICE_SHOP_URL (default http://localhost:3001) with the two test
users registered (see README). Validates that the core IDOR/BOLA class is found.

Run a Juice Shop first:
    docker run -d --name juiceshop -p 3001:3000 bkimminich/juice-shop
then register the two users (alice-bola@test.local / bob-bola@test.local) and
add a basket item to each, as the README describes.
"""
from __future__ import annotations

import asyncio
import os

import httpx
import pytest

from bacscan.config import ScanConfig
from bacscan.engine.harvest import run_harvest
from bacscan.engine.testing import run_test
from bacscan.pipeline import run_discover
from bacscan.store import Store

JUICE = os.environ.get("JUICE_SHOP_URL", "http://localhost:3001")


def _reachable() -> bool:
    try:
        return httpx.get(JUICE + "/", timeout=2).status_code == 200
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _reachable(),
                                reason=f"Juice Shop not reachable at {JUICE}")


def _cfg() -> ScanConfig:
    return ScanConfig.model_validate({
        "target": JUICE,
        "scope": {"origins": [JUICE]},
        "rate": {"rps": 25, "concurrency": 8},
        "discovery": {"use_browser": False, "seed_paths": [
            "/rest/basket/1", "/api/Users", "/api/Users/1", "/api/Products/1",
            "/api/Feedbacks/1", "/api/BasketItems/1"]},
        "roles": [
            {"name": "admin", "level": 100,
             "auth": {"type": "login_flow", "kind": "json", "url": "/rest/user/login",
                      "payload": {"email": "admin@juice-sh.op", "password": "admin123"},
                      "token_json_path": "authentication.token"}},
            {"name": "alice", "level": 10,
             "auth": {"type": "login_flow", "kind": "json", "url": "/rest/user/login",
                      "payload": {"email": "alice-bola@test.local", "password": "Password1!"},
                      "token_json_path": "authentication.token"}},
            {"name": "bob", "level": 10,
             "auth": {"type": "login_flow", "kind": "json", "url": "/rest/user/login",
                      "payload": {"email": "bob-bola@test.local", "password": "Password2!"},
                      "token_json_path": "authentication.token"}},
            {"name": "anon", "level": 0},
        ],
    })


def test_juiceshop_finds_basket_idor():
    cfg = _cfg()
    asyncio.run(run_discover(cfg))
    run_harvest(cfg)
    run_test(cfg)
    store = Store.latest()
    confirmed = " ".join(r["title"] for r in store.db.execute(
        "SELECT title FROM findings WHERE verdict='confirmed'").fetchall())
    # the signature Juice Shop access-control bug: basket IDOR
    assert "/rest/basket/" in confirmed, f"basket IDOR not confirmed; got: {confirmed}"
    # and at least one more object-level IDOR
    assert any(k in confirmed for k in ("/api/Users/", "/api/Feedbacks/",
                                        "/api/BasketItems/")), confirmed
