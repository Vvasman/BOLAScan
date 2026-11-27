"""lab_api — a deliberately vulnerable FastAPI app for BACScan's e2e tests.

Every route is tagged in its docstring as [VULN:<id>] or [CONTROL:<id>] so the
ground-truth YAML can be cross-checked. Two tenants (t1, t2), several users, a
JWT HS256 login (60s expiry), plus header/apikey/basic/oauth modes on sub-routers.

Seeded principals:
  admin  (id=1, tenant=t1, role=admin)
  alice  (id=2, tenant=t1, role=user)       password: alice-pw
  bob    (id=3, tenant=t2, role=user)        password: bob-pw
Documents, notes, groups and vault items are owned per-user so horizontal IDOR
has a real victim to cross.
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Optional

import jwt
from fastapi import APIRouter, Body, Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

SECRET = "lab-api-secret-key-do-not-use-in-prod-0123456789"
ALGO = "HS256"
TOKEN_TTL = 1800  # long enough that a full scan won't hit expiry; refresh is unit-tested

app = FastAPI(title="BACScan Lab API", version="1.0.0")

# A request log + a toggle for anti-overfit e2e assertions:
#  * REQUEST_LOG records every (method, path) so a test can assert the scanner
#    never sent a non-GET in read-only mode (the P0 safety claim).
#  * RATE_LIMIT, when on, returns 429 with Retry-After so the SessionGuard backoff
#    is exercised (a scan must not mistake a 429 for "no access").
REQUEST_LOG: list[dict] = []
RATE_LIMIT = {"on": False, "n": 0, "every": 0}


@app.middleware("http")
async def _record(request: Request, call_next):
    if request.url.path not in ("/health", "/__log", "/__reset"):
        REQUEST_LOG.append({"method": request.method, "path": request.url.path})
    if RATE_LIMIT["on"] and request.method == "GET" and RATE_LIMIT["every"]:
        RATE_LIMIT["n"] += 1
        if RATE_LIMIT["n"] % RATE_LIMIT["every"] == 0:
            return JSONResponse(status_code=429, content={"detail": "slow down"},
                                headers={"Retry-After": "0"})
    return await call_next(request)


@app.get("/__log", include_in_schema=False)
def _get_log():
    return {"requests": REQUEST_LOG, "writes": [r for r in REQUEST_LOG
                                                if r["method"] not in ("GET", "HEAD", "OPTIONS")]}


@app.post("/__reset", include_in_schema=False)
def _reset(cfg: dict = Body(default={})):
    REQUEST_LOG.clear()
    RATE_LIMIT.update({"on": cfg.get("rate_limit", False), "n": 0,
                       "every": cfg.get("every", 0)})
    return {"ok": True, "rate_limit": RATE_LIMIT["on"]}

# --------------------------------------------------------------------------- #
# Seed data
# --------------------------------------------------------------------------- #
USERS = {
    1: {"id": 1, "username": "admin", "tenant": "t1", "role": "admin", "password": "admin-pw",
        "email": "admin@t1.example", "doc_uuid": str(uuid.uuid4())},
    2: {"id": 2, "username": "alice", "tenant": "t1", "role": "user", "password": "alice-pw",
        "email": "alice@t1.example", "doc_uuid": str(uuid.uuid4())},
    3: {"id": 3, "username": "bob", "tenant": "t2", "role": "user", "password": "bob-pw",
        "email": "bob@t2.example", "doc_uuid": str(uuid.uuid4())},
}
BY_NAME = {u["username"]: u for u in USERS.values()}

# documents keyed by uuid (secret id leaked only in the owner's list)
DOCUMENTS = {u["doc_uuid"]: {"uuid": u["doc_uuid"], "owner": u["id"],
                             "title": f"{u['username']}'s private doc",
                             "body": f"SECRET-{u['username'].upper()}-CONTENT"}
             for u in USERS.values()}

# notes keyed by int id
NOTES = {
    10: {"id": 10, "owner": 2, "text": "alice note ALICE-NOTE-SECRET"},
    11: {"id": 11, "owner": 3, "text": "bob note BOB-NOTE-SECRET"},
    12: {"id": 12, "owner": 1, "text": "admin note ADMIN-NOTE-SECRET"},
}

# groups: group 100 owned by admin(t1); membership roles decide power
GROUPS = {
    100: {"id": 100, "owner": 1, "tenant": "t1", "name": "admins",
          "members": {1: "owner"}},
    200: {"id": 200, "owner": 2, "tenant": "t1", "name": "alice-team",
          "members": {2: "owner"}},
}

# vault items with correct per-owner checks (negative control)
VAULT = {str(uuid.uuid4()): {"owner": 2, "secret": "alice-vault"},
         str(uuid.uuid4()): {"owner": 3, "secret": "bob-vault"}}

PRODUCTS = [{"id": i, "name": f"product-{i}", "price": i * 10} for i in range(1, 6)]
API_KEYS = {"alice-key": 2, "bob-key": 3}


def make_token(user: dict) -> str:
    return jwt.encode({"sub": str(user["id"]), "username": user["username"],
                       "role": user["role"], "tenant": user["tenant"],
                       "exp": int(time.time()) + TOKEN_TTL}, SECRET, algorithm=ALGO)


def current_user(authorization: Optional[str] = Header(None)) -> dict:
    """Properly verified JWT auth (the correct path)."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token")
    token = authorization.split(" ", 1)[1]
    try:
        claims = jwt.decode(token, SECRET, algorithms=[ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "token expired")
    except Exception:
        raise HTTPException(401, "invalid token")
    uid = int(claims["sub"])
    if uid not in USERS:
        raise HTTPException(401, "unknown user")
    return USERS[uid]


def token_role(authorization: Optional[str] = Header(None)) -> str:
    """Authorization decisions derive from the TOKEN, not the mutable profile — so
    a mass-assignment of the profile role does not silently grant privilege and
    does not contaminate other tests. (Realistic design.)"""
    token = (authorization or "").split(" ", 1)[-1]
    try:
        return jwt.decode(token, SECRET, algorithms=[ALGO]).get("role", "user")
    except Exception:
        return "user"


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #
@app.post("/api/login", tags=["auth"])
def login(creds: dict = Body(...)):
    u = BY_NAME.get(creds.get("username"))
    if not u or u["password"] != creds.get("password"):
        raise HTTPException(401, "bad credentials")
    return {"token": make_token(u), "user": {"id": u["id"], "username": u["username"]}}


@app.get("/api/me", tags=["user"])
def whoami(user: dict = Depends(current_user)):
    """[CONTROL:self] Always returns the caller's own record — not IDOR."""
    return {"id": user["id"], "username": user["username"],
            "tenant": user["tenant"], "role": user["role"]}


@app.get("/api/me/profile", tags=["user"])
def me_profile(id: Optional[int] = None, user: dict = Depends(current_user)):
    """[CONTROL:self-ignores-id] Ignores ?id= and returns caller's data."""
    return {"id": user["id"], "email": user["email"]}  # id param intentionally ignored


# --------------------------------------------------------------------------- #
# VULNERABILITIES
# --------------------------------------------------------------------------- #
@app.get("/api/users/{uid}/profile", tags=["user"])
def user_profile(uid: int, user: dict = Depends(current_user)):
    """[VULN:idor-int] No ownership check — any user reads any user's profile."""
    if uid not in USERS:
        raise HTTPException(404, "not found")
    u = USERS[uid]
    return {"id": u["id"], "username": u["username"], "email": u["email"],
            "tenant": u["tenant"], "role": u["role"]}


@app.get("/api/documents", tags=["docs"])
def list_my_documents(user: dict = Depends(current_user)):
    """Lists only the caller's docs — this is correct; it leaks the owner's uuid."""
    return [d for d in DOCUMENTS.values() if d["owner"] == user["id"]]


@app.get("/api/documents/{doc_uuid}", tags=["docs"])
def get_document(doc_uuid: str, user: dict = Depends(current_user)):
    """[VULN:idor-uuid] No ownership check — guessy-but-unguessable uuid, still IDOR
    because the uuid is obtainable from another user's data / referrer / logs."""
    d = DOCUMENTS.get(doc_uuid)
    if not d:
        raise HTTPException(404, "not found")
    return d


@app.post("/api/documents/bulk", tags=["docs"])
def bulk_documents(payload: dict = Body(...), user: dict = Depends(current_user)):
    """[VULN:idor-body-array] Accepts {"ids": ["uuid", ...]} with no ownership filter."""
    ids = payload.get("ids", [])
    return [DOCUMENTS[i] for i in ids if i in DOCUMENTS]


@app.get("/api/account/statement", tags=["account"])
def account_statement(x_account_id: Optional[int] = Header(None),
                      user: dict = Depends(current_user)):
    """[VULN:idor-header] Trusts X-Account-Id header instead of the token subject."""
    target = x_account_id if x_account_id is not None else user["id"]
    if target not in USERS:
        raise HTTPException(404, "not found")
    return {"account": target, "balance": 1000 + target,
            "owner_email": USERS[target]["email"]}


@app.put("/api/groups/{gid}/members/{member_id}", tags=["groups"])
def set_group_member(gid: int, member_id: int, payload: dict = Body(...),
                     user: dict = Depends(current_user)):
    """[VULN:priv-esc-mixed] Changes a member's role in a group WITHOUT checking the
    caller owns/administers the group. Lets a low-priv user add THEMSELVES as owner
    of a victim's group (mixed ownership: victim gid + attacker uid)."""
    g = GROUPS.get(gid)
    if not g:
        raise HTTPException(404, "no such group")
    role = payload.get("role", "member")
    g["members"][member_id] = role           # <-- missing: assert user owns g
    return {"group": gid, "member": member_id, "role": role, "members": g["members"]}


# --- group CRUD so the scanner's canary engine has a create->read->delete cycle - #
_group_seq = [300]


@app.post("/api/groups", tags=["groups"])
def create_group(payload: dict = Body(...), user: dict = Depends(current_user)):
    """Create a group owned by the caller (used as a safe canary by the scanner)."""
    gid = _group_seq[0]; _group_seq[0] += 1
    GROUPS[gid] = {"id": gid, "owner": user["id"], "tenant": user["tenant"],
                   "name": payload.get("name", f"group-{gid}"), "members": {user["id"]: "owner"}}
    return GROUPS[gid]


@app.get("/api/groups/{gid}", tags=["groups"])
def get_group(gid: int, user: dict = Depends(current_user)):
    """[CONTROL:group-read] Owner/member read-back (lets the canary verify changes)."""
    g = GROUPS.get(gid)
    if not g:
        raise HTTPException(404, "no such group")
    if user["id"] not in g["members"] and g["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")
    return g


@app.delete("/api/groups/{gid}", tags=["groups"])
def delete_group(gid: int, user: dict = Depends(current_user)):
    """[CONTROL:group-delete] Owner-only delete (canary cleanup)."""
    g = GROUPS.get(gid)
    if not g:
        raise HTTPException(404, "no such group")
    if g["owner"] != user["id"]:
        raise HTTPException(403, "only owner may delete")
    GROUPS.pop(gid, None)
    return {"deleted": gid}


@app.patch("/api/users/me", tags=["user"])
def update_me(payload: dict = Body(...), user: dict = Depends(current_user)):
    """[VULN:mass-assign] Blindly merges the payload, so role/isAdmin/tenant can be set."""
    user.update(payload)                      # <-- mass assignment
    return {"id": user["id"], "role": user.get("role"), "tenant": user.get("tenant")}


@app.get("/api/notes", tags=["notes"])
def list_notes(user: dict = Depends(current_user)):
    """List the caller's own notes (leaks note ids the scanner can harvest)."""
    return [n for n in NOTES.values() if n["owner"] == user["id"]]


@app.post("/api/notes", tags=["notes"])
def create_note(payload: dict = Body(...), user: dict = Depends(current_user)):
    """Create a note owned by the caller (canary create for the DELETE method-gap)."""
    nid = max(NOTES) + 1 if NOTES else 1
    NOTES[nid] = {"id": nid, "owner": user["id"], "text": payload.get("text", "note")}
    return NOTES[nid]


@app.get("/api/notes/{nid}", tags=["notes"])
def get_note(nid: int, user: dict = Depends(current_user)):
    """[CONTROL:notes-get-ok] GET checks ownership correctly."""
    n = NOTES.get(nid)
    if not n:
        raise HTTPException(404, "not found")
    if n["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")
    return n


@app.delete("/api/notes/{nid}", tags=["notes"])
def delete_note(nid: int, user: dict = Depends(current_user)):
    """[VULN:method-gap] DELETE on the same route forgot the ownership check that GET has."""
    n = NOTES.get(nid)
    if not n:
        raise HTTPException(404, "not found")
    NOTES.pop(nid, None)                       # <-- no ownership check
    return {"deleted": nid}


@app.get("/admin/dashboard", tags=["admin"])
def admin_dashboard(user: dict = Depends(current_user), role: str = Depends(token_role)):
    """[CONTROL:admin-ok] Proper admin gate (token-derived role)."""
    if role != "admin":
        raise HTTPException(403, "admins only")
    return {"secret_metrics": "ADMIN-DASHBOARD-DATA"}


@app.get("/admin/dashboard/", tags=["admin"])
def admin_dashboard_slash(user: dict = Depends(current_user)):
    """[VULN:path-bypass] Trailing-slash variant skips the admin gate."""
    return {"secret_metrics": "ADMIN-DASHBOARD-DATA"}  # <-- no role check


@app.get("/api/admin/metrics", tags=["admin"])
def admin_metrics(authorization: Optional[str] = Header(None)):
    """[VULN:jwt-nocheck] Decodes WITHOUT verifying the signature and trusts role claim —
    accepts alg:none and forged/elevated claims."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing token")
    token = authorization.split(" ", 1)[1]
    claims = jwt.decode(token, options={"verify_signature": False})  # <-- broken
    if claims.get("role") != "admin":
        raise HTTPException(403, "admins only")
    return {"metrics": "FORGED-ADMIN-METRICS-OK"}


# --------------------------------------------------------------------------- #
# NEGATIVE CONTROLS (must NOT be flagged)
# --------------------------------------------------------------------------- #
@app.get("/api/products", tags=["catalog"])
def products():
    """[CONTROL:public] Public catalog — same for everyone, no auth, by design."""
    return PRODUCTS


@app.get("/api/secret", tags=["misc"])
def secret_denied(user: dict = Depends(current_user), role: str = Depends(token_role)):
    """[CONTROL:denied-in-200] Returns HTTP 200 with a forbidden body — not access."""
    if role != "admin":
        return JSONResponse(status_code=200, content={"error": "forbidden", "data": None})
    return {"error": None, "data": "REAL-SECRET"}


@app.get("/api/vault/{item_id}", tags=["vault"])
def get_vault(item_id: str, user: dict = Depends(current_user)):
    """[CONTROL:uuid-checked] Random-uuid resource WITH a correct ownership check."""
    item = VAULT.get(item_id)
    if not item:
        raise HTTPException(404, "not found")
    if item["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")
    return item


@app.get("/api/tenant/{tid}/billing", tags=["tenant"])
def tenant_billing(tid: str, user: dict = Depends(current_user)):
    """[CONTROL:tenant-scoped] Correctly scoped to the caller's tenant."""
    if user["tenant"] != tid:
        raise HTTPException(403, "wrong tenant")
    return {"tenant": tid, "invoice": f"INVOICE-{tid}"}


# --------------------------------------------------------------------------- #
# Alternate auth-mode routers (exercise the providers)
# --------------------------------------------------------------------------- #
apikey_router = APIRouter(prefix="/apikey", tags=["apikey"])


@apikey_router.get("/account/{uid}")
def apikey_account(uid: int, x_api_key: Optional[str] = Header(None)):
    """[VULN:idor-int-apikey] API-key auth, no ownership check on uid."""
    if x_api_key not in API_KEYS:
        raise HTTPException(401, "bad key")
    if uid not in USERS:
        raise HTTPException(404, "not found")
    return {"id": uid, "email": USERS[uid]["email"]}


app.include_router(apikey_router)


# --------------------------------------------------------------------------- #
# ANTI-OVERFIT CONTROLS (added in hardening — each must NOT be flagged)
# --------------------------------------------------------------------------- #
REVIEWS = {i: {"id": i, "title": f"Forbidden Planet review #{i}",
               "owner_id": 1, "body": "a classic; access denied to spoilers below"}
           for i in range(1, 4)}   # legit data whose text contains deny words + owner_id


@app.get("/api/reviews/{rid}", tags=["reviews"])
def get_review(rid: int, user: dict = Depends(current_user)):
    """[CONTROL:deny-words-in-data] Public-ish review whose body literally says
    'access denied' / 'Forbidden' — a shape-UNaware deny check would hide a real
    leak here, and a naive one would call this data a denial."""
    r = REVIEWS.get(rid)
    if not r:
        raise HTTPException(404, "not found")
    return r   # same for every caller: not IDOR (anon can't reach it, but all users see the same)


BIGLIST = [{"id": i, "sku": f"SKU-{i:06d}", "name": f"item {i}",
            "blurb": "x" * 60} for i in range(1, 600)]   # > 20 KB response


@app.get("/api/inventory", tags=["catalog"])
def inventory(user: dict = Depends(current_user)):
    """[CONTROL:big-list] A >20KB list — truncating the stored body would make
    harvest silently lose ids (the B5 trap). Shared, so not a finding."""
    return BIGLIST


@app.post("/api/search", tags=["search"])
def search(payload: dict = Body(...), user: dict = Depends(current_user)):
    """[CONTROL:read-post] A POST that only READS (search). Correctly scopes
    results to the caller, so substituting another owner_id returns nothing."""
    owner = payload.get("owner_id", user["id"])
    if owner != user["id"]:
        return {"results": []}          # proper scoping -> no cross-user leak
    return {"results": [n for n in NOTES.values() if n["owner"] == user["id"]]}


class WidgetIn(BaseModel):
    name: str


WIDGETS: dict[int, dict] = {}
_widget_seq = [900]


@app.post("/api/widgets", tags=["widgets"])
def create_widget(w: WidgetIn, user: dict = Depends(current_user)):
    """[CONTROL:schema-create] Strict schema: extra privilege fields are IGNORED
    (Pydantic drops them), so mass-assign-on-create must NOT confirm here."""
    wid = _widget_seq[0]; _widget_seq[0] += 1
    WIDGETS[wid] = {"id": wid, "name": w.name, "owner": user["id"], "role": "member"}
    return WIDGETS[wid]


@app.get("/api/widgets/{wid}", tags=["widgets"])
def get_widget(wid: int, user: dict = Depends(current_user)):
    w = WIDGETS.get(wid)
    if not w:
        raise HTTPException(404, "not found")
    if w["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")      # [CONTROL] owner-checked
    return w


@app.delete("/api/widgets/{wid}", tags=["widgets"])
def delete_widget(wid: int, user: dict = Depends(current_user)):
    w = WIDGETS.get(wid)
    if w and w["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")      # [CONTROL] owner-checked
    WIDGETS.pop(wid, None)
    return {"deleted": wid}


@app.post("/api/campaigns", tags=["campaigns"])
def create_campaign(payload: dict = Body(...), user: dict = Depends(current_user)):
    """[VULN:mass-assign-create] Blindly stores the payload, so a caller can set
    its own `role`/`owner` on the new object (privilege granted at create time)."""
    cid = _widget_seq[0]; _widget_seq[0] += 1
    obj = {"id": cid, "owner": user["id"]}
    obj.update(payload)                 # <-- mass assignment on create
    WIDGETS[cid] = obj
    return obj


@app.get("/api/campaigns/{cid}", tags=["campaigns"])
def get_campaign(cid: int, user: dict = Depends(current_user)):
    c = WIDGETS.get(cid)
    if not c:
        raise HTTPException(404, "not found")
    if c["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")      # [CONTROL] owner-checked
    return c


@app.delete("/api/campaigns/{cid}", tags=["campaigns"])
def delete_campaign(cid: int, user: dict = Depends(current_user)):
    c = WIDGETS.get(cid)
    if c and c["owner"] != user["id"]:
        raise HTTPException(403, "forbidden")      # [CONTROL] owner-checked
    WIDGETS.pop(cid, None)
    return {"deleted": cid}


# --------------------------------------------------------------------------- #
# CORS misconfig (reflect Origin + credentials) — applied globally
# --------------------------------------------------------------------------- #
@app.middleware("http")
async def reflect_cors(request: Request, call_next):
    """[VULN:cors-reflect] Reflects any Origin and allows credentials."""
    resp = await call_next(request)
    origin = request.headers.get("origin")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin      # <-- reflects
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.get("/health", include_in_schema=False)
def health():
    return {"ok": True}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
