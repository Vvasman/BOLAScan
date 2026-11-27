"""SQLite run store — the backbone that makes phases resumable and queryable.

One database per run at runs/<timestamp>/run.db. Every phase writes here, so
`discover`, `harvest`, `test`, `report` can run separately and a crashed run can
resume. The Claude skill queries this db (via `bacscan report`) to grade findings.

Tables
  roles        identities seen this run (resolved principal markers)
  requests     every HTTP exchange we made (role-tagged), with redacted auth
  endpoints    templated API surface (method + template), seen_by_roles
  values       harvested identifiers and their owning role (the ValueGraph)
  attempts     each attack variant replayed (attacker vs victim) + diff signals
  findings     scored candidates with stable fingerprint + verdict
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS roles (
    name TEXT PRIMARY KEY,
    level INTEGER,
    tenant TEXT,
    auth_type TEXT,
    principal TEXT,          -- resolved unique id (sub / whoami marker)
    ok INTEGER DEFAULT 0     -- auth-check passed
);

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT,
    method TEXT,
    url TEXT,
    req_headers TEXT,        -- json, auth redacted
    req_body TEXT,
    status INTEGER,
    resp_headers TEXT,       -- json
    resp_body TEXT,          -- truncated
    content_type TEXT,
    elapsed_ms INTEGER,
    source TEXT,             -- crawl|openapi|har|static|replay|canary|auth
    ts REAL
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    method TEXT,
    template TEXT,           -- /api/Users/{int}
    params TEXT,             -- json: list of param descriptors
    seen_by_roles TEXT,      -- json: [role,...]
    sample_url TEXT,
    sample_body TEXT,
    source TEXT,
    UNIQUE(method, template)
);

CREATE TABLE IF NOT EXISTS values_ (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    value TEXT,
    vtype TEXT,              -- int|uuid|objectid|email|hash|slug
    owner_role TEXT,         -- role whose data this value appeared in ('*'=shared)
    source_endpoint TEXT,
    json_path TEXT,
    weight REAL DEFAULT 1.0,
    UNIQUE(value, owner_role, source_endpoint)
);

CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint_id INTEGER,
    attacker TEXT,
    victim TEXT,
    variant TEXT,            -- identity_swap|foreign_sub|mixed|pollution|massassign|neighbor|bypass
    method TEXT,
    url TEXT,
    req_body TEXT,
    status INTEGER,
    resp_body TEXT,          -- truncated
    signals TEXT,            -- json: diff signal bag
    request_id INTEGER,
    ts REAL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT UNIQUE,
    verdict TEXT,            -- confirmed|needs_validation|rejected (script prior)
    score REAL,
    cwe TEXT,
    boundary TEXT,           -- vertical|horizontal|tenant|unauth
    attacker TEXT,
    victim TEXT,
    endpoint_id INTEGER,
    title TEXT,
    detail TEXT,             -- json blob: boundary/result/evidence refs
    attempt_id INTEGER
);
"""


def _merge_slots(a: list[dict], b: list[dict]) -> list[dict]:
    """Union slot descriptors by (loc, name, json_path); prefer typed/exampled."""
    out: dict[tuple, dict] = {}
    for s in list(a) + list(b):
        key = (s.get("loc"), s.get("name"), s.get("json_path"))
        cur = out.get(key)
        if cur is None:
            out[key] = dict(s)
        else:
            if not cur.get("type") and s.get("type"):
                cur["type"] = s["type"]
            if not cur.get("example") and s.get("example"):
                cur["example"] = s["example"]
            cur["id_like"] = cur.get("id_like") or s.get("id_like")
    return list(out.values())


def _redact(headers: dict[str, str]) -> dict[str, str]:
    out = {}
    sens = ("authorization", "cookie", "x-api-key", "x-auth-token", "x-xsrf-token")
    for k, v in headers.items():
        out[k] = "<redacted>" if k.lower() in sens else v
    return out


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    @classmethod
    def new_run(cls, base: str | Path = "runs") -> "Store":
        ts = time.strftime("%Y%m%d-%H%M%S")
        s = cls(Path(base) / ts / "run.db")
        s.set_meta("created", ts)
        return s

    @classmethod
    def latest(cls, base: str | Path = "runs") -> "Store":
        runs = sorted(Path(base).glob("*/run.db"))
        if not runs:
            raise FileNotFoundError("no runs found; run `bacscan discover` first")
        return cls(runs[-1])

    # meta ------------------------------------------------------------------ #
    def set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, value))
        self.db.commit()

    def get_meta(self, key: str) -> Optional[str]:
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    # roles ----------------------------------------------------------------- #
    def upsert_role(self, name, level, tenant, auth_type, principal=None, ok=False):
        self.db.execute(
            "INSERT INTO roles(name,level,tenant,auth_type,principal,ok) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET level=?,tenant=?,auth_type=?,principal=?,ok=?",
            (name, level, tenant, auth_type, principal, int(ok),
             level, tenant, auth_type, principal, int(ok)),
        )
        self.db.commit()

    def roles(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM roles").fetchall()

    # requests -------------------------------------------------------------- #
    def log_request(self, role, method, url, req_headers, req_body, status,
                    resp_headers, resp_body, content_type, elapsed_ms, source,
                    body_limit=20000) -> int:
        cur = self.db.execute(
            "INSERT INTO requests(role,method,url,req_headers,req_body,status,"
            "resp_headers,resp_body,content_type,elapsed_ms,source,ts) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (role, method, url, json.dumps(_redact(req_headers or {})),
             (req_body or "")[:body_limit], status,
             json.dumps(dict(resp_headers or {})), (resp_body or "")[:body_limit],
             content_type, elapsed_ms, source, time.time()),
        )
        self.db.commit()
        return cur.lastrowid

    # endpoints ------------------------------------------------------------- #
    def upsert_endpoint(self, method, template, params, seen_by_roles,
                        sample_url, sample_body, source) -> int:
        existing = self.db.execute(
            "SELECT id, seen_by_roles, params, sample_body FROM endpoints WHERE method=? AND template=?",
            (method, template),
        ).fetchone()
        if existing:
            roles = set(json.loads(existing["seen_by_roles"] or "[]")) | set(seen_by_roles)
            merged = _merge_slots(json.loads(existing["params"] or "[]"), params)
            # keep a non-empty sample body if we have one
            new_body = (sample_body or "")[:20000] or existing["sample_body"]
            self.db.execute(
                "UPDATE endpoints SET seen_by_roles=?, params=?, sample_body=? WHERE id=?",
                (json.dumps(sorted(roles)), json.dumps(merged), new_body, existing["id"]),
            )
            self.db.commit()
            return existing["id"]
        cur = self.db.execute(
            "INSERT INTO endpoints(method,template,params,seen_by_roles,sample_url,"
            "sample_body,source) VALUES (?,?,?,?,?,?,?)",
            (method, template, json.dumps(params), json.dumps(sorted(set(seen_by_roles))),
             sample_url, (sample_body or "")[:20000], source),
        )
        self.db.commit()
        return cur.lastrowid

    def endpoints(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM endpoints").fetchall()

    def load_endpoints(self):
        """Return Endpoint objects reconstructed from rows."""
        from .model.endpoint import Endpoint
        return [Endpoint.from_row(r) for r in self.endpoints()]

    # values (ValueGraph) --------------------------------------------------- #
    def add_value(self, value, vtype, owner_role, source_endpoint, json_path, weight=1.0):
        self.db.execute(
            "INSERT OR IGNORE INTO values_(value,vtype,owner_role,source_endpoint,"
            "json_path,weight) VALUES (?,?,?,?,?,?)",
            (str(value), vtype, owner_role, source_endpoint, json_path, weight),
        )
        self.db.commit()

    def values_owned_by(self, role: str, vtype: Optional[str] = None) -> list[sqlite3.Row]:
        q = "SELECT * FROM values_ WHERE owner_role=?"
        args: list[Any] = [role]
        if vtype:
            q += " AND vtype=?"
            args.append(vtype)
        return self.db.execute(q, args).fetchall()

    # attempts -------------------------------------------------------------- #
    def log_attempt(self, endpoint_id, attacker, victim, variant, method, url,
                    req_body, status, resp_body, signals, request_id) -> int:
        cur = self.db.execute(
            "INSERT INTO attempts(endpoint_id,attacker,victim,variant,method,url,"
            "req_body,status,resp_body,signals,request_id,ts) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (endpoint_id, attacker, victim, variant, method, url,
             (req_body or "")[:20000], status, (resp_body or "")[:20000],
             json.dumps(signals), request_id, time.time()),
        )
        self.db.commit()
        return cur.lastrowid

    # findings -------------------------------------------------------------- #
    def upsert_finding(self, fingerprint, verdict, score, cwe, boundary, attacker,
                       victim, endpoint_id, title, detail, attempt_id) -> int:
        cur = self.db.execute(
            "INSERT INTO findings(fingerprint,verdict,score,cwe,boundary,attacker,"
            "victim,endpoint_id,title,detail,attempt_id) VALUES (?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(fingerprint) DO UPDATE SET verdict=?,score=?,title=?,detail=?,attempt_id=?",
            (fingerprint, verdict, score, cwe, boundary, attacker, victim, endpoint_id,
             title, json.dumps(detail), attempt_id,
             verdict, score, title, json.dumps(detail), attempt_id),
        )
        self.db.commit()
        return cur.lastrowid

    def findings(self, min_score: float = 0.0) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM findings WHERE score >= ? ORDER BY score DESC", (min_score,)
        ).fetchall()

    def close(self) -> None:
        self.db.close()
