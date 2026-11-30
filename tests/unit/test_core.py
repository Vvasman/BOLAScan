"""Unit tests for the deterministic core: templating, ValueGraph ownership,
auth identity isolation, JWT tamper, and response diffing."""
from __future__ import annotations

import time

import jwt as pyjwt

from bacscan.auth import jwt_tools
from bacscan.auth.base import Request
from bacscan.auth.factory import build_identity
from bacscan.config import BearerAuth, Role
from bacscan.engine import diff
from bacscan.model.templating import classify, extract_params, id_param_slots
from bacscan.model.values import ValueGraph


# ---- templating ----------------------------------------------------------- #
def test_classify():
    assert classify("12") == "int"
    assert classify("550e8400-e29b-41d4-a716-446655440000") == "uuid"
    assert classify("507f1f77bcf86cd799439011") == "objectid"
    assert classify("a@b.com") == "email"
    assert classify("hello") is None


def test_classify_rejects_dates_as_ids():
    # date/timestamp fragments satisfy the slug shape but must NOT be treated as
    # object identifiers — otherwise a response timestamp gets harvested as an
    # ownership value and substring-matches a victim's unrelated data (false pos).
    for d in ("2026-11", "2026-11-30", "2026-11-30T12:00:00", "2026-11-30T12:00:00Z",
              "2026-11-30T12:00:00.123+02:00"):
        assert classify(d) is None, d
    # a genuine slug id (letters + digits, not a date) still classifies
    assert classify("order-9f3a2b") == "slug"


def test_extract_nested_body_ids():
    tmpl, params = extract_params(
        "POST", "http://x/api/g?tenant=t1",
        {"ids": ["550e8400-e29b-41d4-a716-446655440000"], "member_id": 2})
    slots = id_param_slots(params)
    paths = {p.get("json_path") or p["name"] for p in slots}
    assert "$.ids[0]" in paths and "$.member_id" in paths


# ---- ValueGraph ownership (the int-id vs product-id collision) ------------ #
def test_identity_context_beats_public_collision():
    g = ValueGraph()
    # user id 2 appears in alice's identity context
    g.observe("2", "int", "alice", "/api/me", "$.id", identity=True)
    # product id 2 appears in everyone's generic (public) context
    for role in ("alice", "bob", "admin"):
        g.observe("2", "int", role, "/api/products", "$[1].id", identity=False)
    assert g.owner_of("2") == "alice"      # identity context wins
    # a value only ever seen publicly is shared
    g.observe("9", "int", "alice", "/api/products", "$[8].id", identity=False)
    g.observe("9", "int", "bob", "/api/products", "$[8].id", identity=False)
    assert g.owner_of("9") == "*"


# ---- auth identity isolation (the Autorize false-negative) ---------------- #
def test_strip_before_apply_removes_foreign_identity():
    tok_a = pyjwt.encode({"sub": "A"}, "s", algorithm="HS256")
    idB = build_identity(Role(name="B", auth=BearerAuth(token="TOKEN-B")), "http://x")
    captured = Request("GET", "http://x/o/1", headers={
        "Authorization": f"Bearer {tok_a}", "Cookie": "SESSION=aaa",
        "Content-Type": "application/json"})
    prepared = idB.prepare(captured)
    assert prepared.headers["Authorization"] == "Bearer TOKEN-B"
    assert "Cookie" not in prepared.headers          # foreign cookie stripped
    assert prepared.headers["Content-Type"] == "application/json"  # app header kept


# ---- JWT tamper ----------------------------------------------------------- #
def test_jwt_tamper_variants():
    tok = pyjwt.encode({"sub": "1", "role": "user", "exp": int(time.time()) + 60},
                       "secret", algorithm="HS256")
    labels = {lbl for lbl, _ in jwt_tools.all_tamper_variants(tok)}
    assert {"alg_none", "strip_sig", "elevated_claim"} <= labels
    _, elevated = jwt_tools.tamper_elevate_claim(tok, {"role": "admin"})
    assert jwt_tools.decode_claims(elevated)["role"] == "admin"


# ---- diff ----------------------------------------------------------------- #
def test_denied_in_200_detected():
    assert diff.is_denied_body('{"error":"forbidden","data":null}')
    assert not diff.is_denied_body('{"data":"REAL-SECRET"}')


def test_similarity_masks_volatile():
    a = '{"id":1,"name":"x","createdAt":"2020"}'
    b = '{"id":1,"name":"x","createdAt":"2099"}'
    assert diff.similarity(a, b) == 1.0     # volatile createdAt masked
    c = '{"id":2,"name":"y","createdAt":"2020"}'
    assert diff.similarity(a, c) < 1.0


def test_markers_found():
    body = '{"email":"victim@x.com","balance":10}'
    assert diff.find_markers(body, ["victim@x.com", "other@x.com"]) == ["victim@x.com"]
