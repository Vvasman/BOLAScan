"""run_harvest: build the ValueGraph from recorded responses + JWT claims.

Ownership attribution must survive id collisions (user id 2 vs product id 2).
Two signals separate identity values from public/catalog values:

  * identity field/endpoint — the value sits in an ownership-bearing position
    (field named id/sub/owner/*_id/email/account, or a self endpoint /me,/profile).
  * NOT anon-readable — the value came from a response anon could NOT fetch.
    Anything anon can read (status 2xx for the anon role) is public context, so a
    product id in a public catalog never counts as an identity value.

A value is owned by role A if A alone sees it in identity context.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from ..auth.factory import build_provider
from ..auth import jwt_tools
from ..config import ScanConfig
from ..model.templating import classify, _flatten_json, extract_params, id_param_slots
from ..model.values import ValueGraph
from ..store import Store

IDENTITY_FIELD = re.compile(
    r"(^|\.|_)(id|uuid|guid|sub|owner|user_?id|uid|account(_id)?|member(_id)?|"
    r"group_?id|doc(_id)?|order(_id)?|email|username)(\]|$)", re.I)
SELF_ENDPOINT = re.compile(r"/(me|profile|whoami|account|self|current)", re.I)


def _is_identity(json_path: str, url: str) -> bool:
    # A value inside a list/array is one of many the caller can SEE (e.g. an admin
    # /api/Users listing), not identity the caller OWNS — exclude array contexts so
    # a list endpoint doesn't make the caller "own" everyone's ids.
    if "[" in json_path:
        return False
    leaf = json_path.split(".")[-1]
    return bool(IDENTITY_FIELD.search(leaf) or SELF_ENDPOINT.search(urlparse(url).path))


def _claims_values(cfg: ScanConfig, graph: ValueGraph, store: Store) -> None:
    for role in cfg.authed_roles():
        # prefer the live token captured during discover; fall back to a static one
        token = store.get_meta(f"token:{role.name}")
        if not token:
            provider = build_provider(role, cfg.target)
            token = getattr(provider, "token", None)
        claims = jwt_tools.decode_claims(token) if token else None
        if not claims:
            continue
        for value, key in jwt_tools.identity_values(claims):
            t = classify(str(value)) or "slug"
            graph.observe(str(value), t, role.name, "<jwt>", f"$.{key}", identity=True)


def run_harvest(cfg: ScanConfig) -> int:
    store = Store.latest(target=cfg.target)
    store.db.execute("DELETE FROM values_")   # harvest is re-runnable
    graph = ValueGraph()
    _claims_values(cfg, graph, store)

    rows = store.db.execute(
        "SELECT role, method, url, resp_body, status, content_type FROM requests "
        "WHERE role IS NOT NULL AND role != ''").fetchall()
    parse_failures = 0

    # public context = any URL anon could read (2xx)
    public_urls = {r["url"] for r in rows
                   if r["role"] == (cfg.anon_role.name if cfg.anon_role else None)
                   and r["status"] and 200 <= r["status"] < 300}

    role_names = {r.name for r in cfg.authed_roles()}
    for row in rows:
        role = row["role"]
        if role not in role_names:
            continue
        is_public = row["url"] in public_urls
        # id-like values in the URL the role itself requested
        _, url_params = extract_params(row["method"], row["url"], None)
        for p in id_param_slots(url_params):
            if p.get("value") and p.get("type"):
                ident = (not is_public) and bool(
                    IDENTITY_FIELD.search(p["name"]) or SELF_ENDPOINT.search(row["url"]))
                # keep the URL (not "<url>") so the value's resource context —
                # the path segment before it — is recoverable for slot affinity
                graph.observe(str(p["value"]), p["type"], role, row["url"],
                              p.get("json_path") or p["name"], identity=ident)
        # values in the response body
        if row["status"] and 200 <= row["status"] < 300 and row["resp_body"]:
            try:
                body = json.loads(row["resp_body"])
            except Exception:
                if "json" in (row["content_type"] or "") or \
                        row["resp_body"].lstrip()[:1] in ("{", "["):
                    parse_failures += 1   # JSON we could not read: ids lost
                continue
            for jpath, val in _flatten_json(body):
                if not isinstance(val, (str, int)):
                    continue
                t = classify(str(val))
                if not t:
                    continue
                ident = (not is_public) and _is_identity(jpath, row["url"])
                graph.observe(str(val), t, role, row["url"], jpath, identity=ident)

    count = 0
    for ob, owner, weight in graph.resolved():
        store.add_value(ob.value, ob.vtype, owner or "*", ob.endpoint,
                        ob.json_path, weight)
        count += 1
    store.set_meta("harvest_parse_failures", str(parse_failures))
    store.set_meta("harvest_done", "1")
    return count
