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
import os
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
    sample_body TEXT,        -- a REQUEST body observed for this endpoint (never a response)
    source TEXT,
    sample_response TEXT,    -- a response body observed for this endpoint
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

-- write-ahead journal of every state change the scanner makes, so an interrupted
-- run can be undone with `bacscan cleanup` (rows are written BEFORE the mutation)
CREATE TABLE IF NOT EXISTS mutations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT,               -- canary_create|self_escalation|...
    role TEXT,               -- identity that must send the undo request
    undo TEXT,               -- json: {method,url,body}
    state TEXT,              -- pending|done|failed|orphaned
    detail TEXT,
    ts REAL
);

-- what was (and was NOT) tested, and why: absence of findings is only
-- meaningful next to this ledger
CREATE TABLE IF NOT EXISTS coverage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint TEXT,           -- endpoint signature
    attacker TEXT,
    victim TEXT,
    family TEXT,             -- variant family or '*'
    status TEXT,             -- tested|skipped|error
    reason TEXT,
    ts REAL
);

-- per-identity transport outcomes (ok/out_of_scope/transport_error/rate_limited/
-- server_error/auth_lost) so a degraded scan is visible in the report
CREATE TABLE IF NOT EXISTS outcomes (
    role TEXT,
    outcome TEXT,
    n INTEGER DEFAULT 0,
    PRIMARY KEY (role, outcome)
);
"""

VERDICT_RANK = {"confirmed": 3, "needs_validation": 2, "rejected": 1}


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


class TargetMismatch(RuntimeError):
    pass


# Where runs live. Overridable (BACSCAN_RUNS env / --runs-dir) so a phase run from
# another working directory still finds the same run.
DEFAULT_RUNS = os.environ.get("BACSCAN_RUNS", "runs")
# A run explicitly selected for this process (CLI --run); wins over "latest".
_SELECTED_RUN: Optional[Path] = None


def select_run(path: Optional[str]) -> None:
    global _SELECTED_RUN
    if path:
        p = Path(path)
        _SELECTED_RUN = p if p.name == "run.db" else p / "run.db"


class Store:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self._migrate()
        self.db.commit()

    def _migrate(self) -> None:
        cols = {r["name"] for r in self.db.execute("PRAGMA table_info(endpoints)")}
        if "sample_response" not in cols:
            self.db.execute("ALTER TABLE endpoints ADD COLUMN sample_response TEXT")

    @classmethod
    def new_run(cls, base: str | Path = None, target: Optional[str] = None) -> "Store":
        base = Path(base or DEFAULT_RUNS)
        ts = time.strftime("%Y%m%d-%H%M%S")
        path = base / ts / "run.db"
        n = 1
        while path.exists():           # two runs in the same second must not share a db
            path = base / f"{ts}-{n}" / "run.db"
            n += 1
        s = cls(path)
        s.set_meta("created", ts)
        if target:
            s.set_meta("target", target)
        return s

    @classmethod
    def latest(cls, base: str | Path = None, target: Optional[str] = None) -> "Store":
        """The selected (--run) or most recent run. If `target` is given, refuse a
        run recorded for a different target — testing one app's config against
        another app's discovered surface produces garbage."""
        if _SELECTED_RUN is not None:
            path = _SELECTED_RUN
            if not path.exists():
                raise FileNotFoundError(f"run not found: {path}")
        else:
            runs = sorted(Path(base or DEFAULT_RUNS).glob("*/run.db"),
                          key=lambda p: p.stat().st_mtime)
            if not runs:
                raise FileNotFoundError("no runs found; run `bacscan discover` first")
            path = runs[-1]
        s = cls(path)
        if target:
            recorded = (s.get_meta("target") or "").rstrip("/")
            if recorded and recorded != target.rstrip("/"):
                raise TargetMismatch(
                    f"run {path} was recorded for {recorded}, not {target}; "
                    f"pass --run to pick the right run")
        return s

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
    # Response bodies are kept whole up to RESP_LIMIT: a truncated JSON body cannot be
    # parsed, and harvest would silently lose every id in it.
    RESP_LIMIT = 5_000_000

    def log_request(self, role, method, url, req_headers, req_body, status,
                    resp_headers, resp_body, content_type, elapsed_ms, source,
                    body_limit=20000) -> int:
        cur = self.db.execute(
            "INSERT INTO requests(role,method,url,req_headers,req_body,status,"
            "resp_headers,resp_body,content_type,elapsed_ms,source,ts) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (role, method, url, json.dumps(_redact(req_headers or {})),
             (req_body or "")[:body_limit], status,
             json.dumps(dict(resp_headers or {})), (resp_body or "")[:self.RESP_LIMIT],
             content_type, elapsed_ms, source, time.time()),
        )
        self.db.commit()
        return cur.lastrowid

    # endpoints ------------------------------------------------------------- #
    def upsert_endpoint(self, method, template, params, seen_by_roles,
                        sample_url, sample_body, source, sample_response=None) -> int:
        """sample_body is a REQUEST body only; sample_response a response body."""
        existing = self.db.execute(
            "SELECT id, seen_by_roles, params, sample_body, sample_response FROM endpoints "
            "WHERE method=? AND template=?",
            (method, template),
        ).fetchone()
        if existing:
            roles = set(json.loads(existing["seen_by_roles"] or "[]")) | set(seen_by_roles)
            merged = _merge_slots(json.loads(existing["params"] or "[]"), params)
            # keep the first non-empty request sample; later ones may be partial
            new_body = existing["sample_body"] or (sample_body or "")[:20000]
            new_resp = existing["sample_response"] or (sample_response or "")[:20000]
            self.db.execute(
                "UPDATE endpoints SET seen_by_roles=?, params=?, sample_body=?, "
                "sample_response=? WHERE id=?",
                (json.dumps(sorted(roles)), json.dumps(merged), new_body, new_resp,
                 existing["id"]),
            )
            self.db.commit()
            return existing["id"]
        cur = self.db.execute(
            "INSERT INTO endpoints(method,template,params,seen_by_roles,sample_url,"
            "sample_body,source,sample_response) VALUES (?,?,?,?,?,?,?,?)",
            (method, template, json.dumps(params), json.dumps(sorted(set(seen_by_roles))),
             sample_url, (sample_body or "")[:20000], source,
             (sample_response or "")[:20000]),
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
        """Insert or merge a finding. A weaker later verdict never overwrites a
        stronger one, and every (attacker, victim) pair that reproduced the root
        cause is accumulated in detail.affected_pairs (blast radius)."""
        prev = self.db.execute("SELECT verdict, score, detail FROM findings WHERE fingerprint=?",
                               (fingerprint,)).fetchone()
        pair = f"{attacker}->{victim}"
        if prev is not None:
            pdetail = json.loads(prev["detail"] or "{}")
            pairs = list(dict.fromkeys(pdetail.get("affected_pairs", []) + [pair]))
            if (VERDICT_RANK.get(prev["verdict"], 0), prev["score"]) >= \
                    (VERDICT_RANK.get(verdict, 0), score):
                pdetail["affected_pairs"] = pairs
                self.db.execute("UPDATE findings SET detail=? WHERE fingerprint=?",
                                (json.dumps(pdetail), fingerprint))
                self.db.commit()
                return 0
            detail = {**detail, "affected_pairs": pairs}
        else:
            detail = {**detail, "affected_pairs": [pair]}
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

    def add_affected_pair(self, fingerprint: str, attacker: str, victim: str) -> None:
        """Record that (attacker->victim) also reproduced an already-recorded root
        cause, WITHOUT touching its verdict/score/title (blast radius only)."""
        row = self.db.execute("SELECT detail FROM findings WHERE fingerprint=?",
                              (fingerprint,)).fetchone()
        if row is None:
            return
        d = json.loads(row["detail"] or "{}")
        pairs = list(dict.fromkeys(d.get("affected_pairs", []) + [f"{attacker}->{victim}"]))
        d["affected_pairs"] = pairs
        self.db.execute("UPDATE findings SET detail=? WHERE fingerprint=?",
                        (json.dumps(d), fingerprint))
        self.db.commit()

    def findings(self, min_score: float = 0.0) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM findings WHERE score >= ? ORDER BY score DESC", (min_score,)
        ).fetchall()

    # mutation journal ------------------------------------------------------ #
    def journal_begin(self, kind: str, role: str, undo: dict, detail: str = "") -> int:
        cur = self.db.execute(
            "INSERT INTO mutations(kind,role,undo,state,detail,ts) VALUES (?,?,?,?,?,?)",
            (kind, role, json.dumps(undo), "pending", detail, time.time()))
        self.db.commit()
        return cur.lastrowid

    def journal_end(self, jid: int, state: str, detail: str = "") -> None:
        self.db.execute("UPDATE mutations SET state=?, detail=? WHERE id=?",
                        (state, detail, jid))
        self.db.commit()

    def journal_update_undo(self, jid: int, undo: dict) -> None:
        self.db.execute("UPDATE mutations SET undo=? WHERE id=?", (json.dumps(undo), jid))
        self.db.commit()

    def mutations(self, states: Iterable[str] = ("pending", "failed", "orphaned")) -> list:
        states = list(states)
        q = "SELECT * FROM mutations WHERE state IN (%s) ORDER BY id DESC" % \
            ",".join("?" * len(states))
        return self.db.execute(q, states).fetchall()

    # coverage + outcomes --------------------------------------------------- #
    def log_coverage(self, endpoint: str, attacker: str, victim: str, family: str,
                     status: str, reason: str = "") -> None:
        self.db.execute(
            "INSERT INTO coverage(endpoint,attacker,victim,family,status,reason,ts) "
            "VALUES (?,?,?,?,?,?,?)",
            (endpoint, attacker, victim, family, status, reason, time.time()))

    def count_outcome(self, role: str, outcome: str, n: int = 1) -> None:
        self.db.execute(
            "INSERT INTO outcomes(role,outcome,n) VALUES (?,?,?) "
            "ON CONFLICT(role,outcome) DO UPDATE SET n=n+?", (role, outcome, n, n))

    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.close()
