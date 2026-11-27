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

SECRET = "lab-api-secret-key-do-not-use-in-prod-0123456789"
ALGO = "HS256"
TOKEN_TTL = 1800  # long enough that a full scan won't hit expiry; refresh is unit-tested

app = FastAPI(title="BACScan Lab API", version="1.0.0")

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


@app.get("/health")
def health():
    return {"ok": True}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
