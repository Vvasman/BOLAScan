"""Regression tests for the FP/FN-sensitive engine logic — one per ★ bug found in
the hardening review, plus table-driven coverage of scoring, canary confirm,
soft-deny detection, structural controls, slot affinity and scope deny rules.

Each of these fails on the pre-hardening `master`.
"""
from __future__ import annotations

from bacscan.config import ScanConfig, Role
from bacscan.engine import canary, diff, mutators
from bacscan.engine.scoring import Signals, score
from bacscan.model.endpoint import Endpoint, Slot
from bacscan.model.values import ValueGraph, value_context


def _sig(**kw):
    base = dict(variant="foreign_sub", boundary="horizontal", cwe="CWE-639",
                attacker_status=200, victim_status=200, anon_status=403,
                control_status=404, sim_victim=1.0, sim_anon=0.0, sim_control=0.0,
                markers_found=[], markers_unique=[], attacker_denied_body=False,
                attacker_len=120)
    base.update(kw)
    return Signals(**base)


# ---- B3: an unverifiable write must be needs_validation, never dropped -------
def test_unverifiable_mutation_is_needs_validation():
    v, sc, cwe, _ = score(_sig(variant="mass_assign", mutating=True,
                               mutation_confirmed=None, attacker_status=0))
    assert v == "needs_validation"          # was "rejected 0.08" on master
    assert score(_sig(variant="mass_assign", mutating=True,
                      mutation_confirmed=True, attacker_status=200))[0] == "confirmed"
    assert score(_sig(variant="mass_assign", mutating=True,
                      mutation_confirmed=False))[0] == "rejected"


# ---- C3: "forbidden" inside real data is NOT a soft deny --------------------
def test_denied_body_is_shape_aware():
    assert diff.is_denied_body('{"error":"forbidden","data":null}')
    assert diff.is_denied_body('{"detail":"Not authorized"}')
    assert diff.is_denied_body('{"errors":[{"message":"Access denied"}],"data":{"o":null}}')
    assert diff.is_denied_body('<h1>403 Forbidden</h1>')
    # real objects that merely contain the word must not count
    assert not diff.is_denied_body('{"id":5,"title":"Forbidden Planet review","owner":"bob@x"}')
    assert not diff.is_denied_body('{"data":"REAL-SECRET"}')
    assert not diff.is_denied_body('{"title":"Access denied policy","body":"...","author":"x","id":3}')


# ---- C1: the bogus-id control is structural, not a string replace -----------
def test_structural_control_does_not_corrupt_host():
    ep = Endpoint.from_concrete("GET", "http://127.0.0.1:8000/api/users/2/profile", None)
    vs = mutators.build_variants(
        ep, {"level": 10}, {"level": 10}, {"int": ["2"]}, "3", False, [],
        base_denied=False)
    fs = [v for v in vs if v.label == "foreign_sub"][0]
    assert "/api/users/2/profile" in fs.url
    url, body, headers = fs.rebuild({"2": "99990001"})
    assert "127.0.0.1:8000" in url                 # host intact (was corrupted on master)
    assert "/api/users/99990001/profile" in url


def test_structural_control_rebuilds_body_id_only():
    ep = Endpoint("POST", "http://x/api/docs/bulk",
                  [Slot("body", "ids", None, "$.ids[0]", id_like=True)],
                  sample_body={"ids": ["2"], "note": "v2"})
    vs = mutators.build_variants(ep, {"level": 10}, {"level": 10},
                                 {"int": ["2"]}, "3", False, [], base_denied=False,
                                 read_like=True)
    fsb = [v for v in vs if v.label == "foreign_sub_body"][0]
    _, body, _ = fsb.rebuild({"2": "99990001"})
    assert body["ids"][0] == "99990001"
    assert body["note"] == "v2"                    # untouched (was "v99990001" on master)


# ---- C2: canary confirm needs a real field change, not a substring match ----
def test_canary_field_change_rejects_coincidence():
    # attacker principal "2": a version counter bumping to 2 is NOT the attacker
    assert canary.field_change('{"id":5,"version":1,"items":[1,1]}',
                               '{"id":5,"version":2,"items":[1,1,1]}', "2", None) is None
    # owner_id already present and unchanged, "owner" word present -> not a change
    assert canary.field_change('{"owner_id":1,"members":{"1":"owner"}}',
                               '{"owner_id":1,"members":{"1":"owner"}}', "2", None) is None
    # a genuine membership add of the attacker principal IS a change
    assert canary.field_change('{"members":{"1":"owner"}}',
                               '{"members":{"1":"owner","2":"owner"}}', "2", None)
    # a fresh write marker appearing is a change
    assert canary.field_change('{"title":"x"}', '{"title":"bolacanary-ab12"}',
                               None, "bolacanary-ab12")


def test_privilege_delta():
    assert canary.privilege_delta({"role": "user"}, {"role": "admin"}, {"role": "admin"})
    assert canary.privilege_delta({"isAdmin": False}, {"isAdmin": True}, {"isAdmin": True})
    assert not canary.privilege_delta({"role": "user"}, {"role": "user"}, {"role": "admin"})
    # echoed request not trusted: before==after==user means no delta
    assert not canary.privilege_delta({"role": "user"}, {"role": "user"}, {"role": "admin"})


# ---- C4: a marker shared with control/anon is not victim-specific ------------
def test_marker_must_be_unique_to_victim():
    # marker also in anon -> rejected (public authors list)
    assert score(_sig(markers_found=["v@x.com"], markers_unique=[]))[0] == "rejected"
    assert score(_sig(markers_found=["v@x.com"], markers_unique=["v@x.com"]))[0] == "confirmed"


# ---- B8 / affinity: the right id for a resource slot ------------------------
def test_slot_affinity_prefers_resource_match():
    ep = Endpoint.from_concrete("GET", "http://x/api/orders/17", None)
    # victim owns user id 2 and order id 17; the /orders/{} slot should get 17 first
    ctx = {"2": {"user"}, "17": {"order"}}
    vs = mutators.build_variants(ep, {"level": 10}, {"level": 10},
                                 {"int": ["2", "17"]}, "3", False, [],
                                 base_denied=False, value_ctx=ctx)
    fs = [v for v in vs if v.label == "foreign_sub"]
    assert fs and fs[0].injected[0] == "17"


def test_value_context_extraction():
    assert value_context("http://x/api/orders/17", "seg3") == {"order"}
    assert value_context("http://x/api/notes", "$[0].id") == {"note"}
    assert "order" in value_context("http://x/api/me", "$.order_id")


# ---- B9: cross-tenant admin pairs are tested --------------------------------
def test_cross_tenant_admin_is_attacked():
    cfg = ScanConfig.model_validate({
        "target": "http://x", "roles": [
            {"name": "admin_a", "level": 100, "tenant": "A"},
            {"name": "user_b", "level": 10, "tenant": "B", "auth": {"type": "bearer", "token": "t"}},
        ]})
    # admin_a (higher level, tenant A) must be allowed to attack user_b (tenant B)
    assert any(a.name == "admin_a" and v.name == "user_b" for a, v in cfg.attack_pairs())


# ---- B4: a read-like POST (search / GraphQL query) is tested read-only ------
def test_read_like_post_is_not_mutating():
    search = Endpoint("POST", "http://x/api/search",
                      [Slot("body", "ownerId", None, "$.ownerId", id_like=True)],
                      sample_body={"ownerId": "2"})
    assert mutators.is_read_like(search)
    gql = Endpoint("POST", "http://x/graphql",
                   [Slot("body", "id", None, "$.variables.v", id_like=True)],
                   sample_body={"query": "query{user(id:$v){email}}"}, operation="user")
    assert mutators.is_read_like(gql)
    mutation = Endpoint("POST", "http://x/graphql", [],
                        sample_body={"query": "mutation{del(id:1)}"}, operation="del")
    assert not mutators.is_read_like(mutation)
    v = [x for x in mutators.build_variants(search, {"level": 10}, {"level": 10},
                                            {"int": ["2"]}, "3", False, [],
                                            base_denied=False, read_like=True)
         if x.label == "foreign_sub_body"][0]
    assert not v.mutating       # was skipped as a write on master


# ---- B4: GraphQL ops don't collapse to one endpoint row ---------------------
def test_graphql_ops_have_distinct_signatures():
    a = Endpoint("POST", "http://x/graphql", [], operation="user")
    b = Endpoint("POST", "http://x/graphql", [], operation="order")
    assert a.signature() != b.signature()
    assert Endpoint("POST", "http://x/graphql", []).signature() == "POST /graphql"


# ---- GET replays never carry a body -----------------------------------------
def test_get_fill_drops_body():
    ep = Endpoint("GET", "http://x/api/thing", sample_body={"stale": 1})
    _, _, body, _ = ep.fill()
    assert body is None


# ---- scope deny rules -------------------------------------------------------
def test_scope_deny_blocks_destructive_and_offorigin():
    from bacscan.scope import Scope
    cfg = ScanConfig.model_validate({
        "target": "http://app", "scope": {"origins": ["http://app"],
        "deny": ["*/logout*", "DELETE */users/*"]},
        "roles": [{"name": "a", "auth": {"type": "bearer", "token": "t"}}]})
    sc = Scope(cfg)
    assert not sc.allowed("GET", "http://app/api/logout")[0]
    assert not sc.allowed("DELETE", "http://app/api/users/3")[0]
    assert not sc.allowed("GET", "http://evil/api")[0]
    assert sc.allowed("GET", "http://app/api/users/3")[0]


# ---- ValueGraph: identity context beats public collision (kept from core) ---
def test_identity_context_wins():
    g = ValueGraph()
    g.observe("2", "int", "alice", "/api/me", "$.id", identity=True)
    for role in ("alice", "bob"):
        g.observe("2", "int", role, "/api/products", "$[1].id", identity=False)
    assert g.owner_of("2") == "alice"


# ---- shared-data FP: markerless sim-confirm needs resource-context match -----
def _hz(**kw):
    base = dict(variant="foreign_sub", boundary="horizontal", cwe="CWE-639",
                attacker_status=200, victim_status=200, anon_status=403,
                control_status=404, sim_victim=1.0, sim_anon=0.0, sim_control=0.0,
                markers_found=[], markers_unique=[], attacker_denied_body=False,
                attacker_len=120, ctx_match=True)
    base.update(kw)
    return Signals(**base)


def _vert(**kw):
    base = dict(variant="identity_swap", boundary="vertical", cwe="CWE-862",
                attacker_status=200, victim_status=200, anon_status=401,
                control_status=None, sim_victim=1.0, sim_anon=0.0, sim_control=0.0,
                markers_found=[], markers_unique=[], attacker_denied_body=False,
                attacker_len=500)
    base.update(kw)
    return Signals(**base)


def test_identity_swap_shared_listing_is_needs_validation_not_confirmed():
    # Real-world FP: a lower-privilege role lists an AUTHORIZED shared resource
    # (any shared listing). The response is byte-identical to the higher-
    # privilege role (sim=1.0) and the only "victim marker" is that role's own id,
    # which any caller of a shared listing sees. This must NOT auto-confirm — it is
    # a policy question (is the lower-priv role authorized?) -> needs_validation.
    v, sc, cwe, _ = score(_vert(markers_unique=["admin-uuid-in-the-list"]))
    assert v == "needs_validation"      # was falsely "confirmed 0.85" on master
    # even without a marker, identical-to-victim data behind auth stays needs_validation
    assert score(_vert())[0] == "needs_validation"


def test_real_vertical_escalation_still_confirms():
    # A genuine escalation carries evidence identity_swap can't: the attacker's own
    # legitimate path is DENIED, but the bypass/tamper variant returns privileged
    # data. The identity_swap downgrade must not weaken these.
    for variant in ("bypass_path", "jwt_tamper", "bypass_header"):
        s = Signals(variant=variant, boundary="vertical", cwe="CWE-862",
                    attacker_status=200, victim_status=None, anon_status=401,
                    control_status=None, sim_victim=0.0, sim_anon=0.0, sim_control=0.0,
                    markers_found=[], markers_unique=[], attacker_denied_body=False,
                    attacker_len=200, self_status=403, self_denied=True, self_sim=0.1)
        assert score(s)[0] == "confirmed", variant


def test_markerless_confirm_requires_context_match():
    # victim owns this object type (doc_uuid from /documents into /documents/{}) -> confirmed
    assert score(_hz(ctx_match=True))[0] == "confirmed"
    # injected id was NOT a victim-owned object of this type (user id into /reviews/{})
    # -> shared/reference data suspected -> needs_validation, not confirmed
    assert score(_hz(ctx_match=False))[0] == "needs_validation"
    # a victim marker overrides: still confirmed even without ctx match
    assert score(_hz(ctx_match=False, markers_found=["v@x"], markers_unique=["v@x"]))[0] == "confirmed"


def test_ctx_match_helper():
    ep = Endpoint.from_concrete("GET", "http://x/api/reviews/3", None)
    slots = ep.id_slots()
    # bob's user id "3" harvested under resource "user" does NOT match /reviews/{}
    assert not mutators._ctx_match(ep, slots, ["3"], {"3": {"user"}})
    # a review id "3" harvested under resource "review" DOES match
    assert mutators._ctx_match(ep, slots, ["3"], {"3": {"review"}})
