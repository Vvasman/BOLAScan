"""Pipeline orchestration: discover -> harvest -> test.

Each phase reads/writes the per-run SQLite store so they can run independently.
`run_discover` creates the run; `run_harvest` and `run_test` attach to the latest.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx

from .auth.base import Identity, Request
from .auth.factory import build_identity
from .config import ScanConfig
from .discovery import graphql, har_import, import_sources, openapi, static_js
from .model.endpoint import Endpoint, Slot
from .model.templating import extract_params, id_param_slots
from .scope import RateLimiter, Scope
from .store import Store


def _parse_body(raw: Optional[str], content_type: str = "") -> Any:
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return raw


async def _send_and_record(store: Store, scope: Scope, limiter: RateLimiter,
                           ident: Identity, method: str, url: str,
                           body: Any, source: str) -> Optional[dict[str, Any]]:
    ok, reason = scope.allowed(method, url)
    if not ok:
        return None
    req = Request(method, url)
    if isinstance(body, (dict, list)):
        req.json = body
    elif isinstance(body, str):
        req.body = body
    try:
        async with limiter:
            resp = await ident.send(req)
    except Exception:
        return None
    rid = store.log_request(ident.name, method, url, dict(req.headers),
                            json.dumps(body) if body is not None else None,
                            resp.status, resp.headers, resp.text,
                            resp.content_type, resp.elapsed_ms, source)
    return {"request_id": rid, "status": resp.status, "body": resp.text,
            "content_type": resp.content_type}


def _register_endpoint(store: Store, method: str, url: str, body: Any,
                       role: str, source: str, resp_body: str = "") -> int:
    ep = Endpoint.from_concrete(method, url, body, source)
    r = ep.to_row()
    return store.upsert_endpoint(r["method"], r["template"], r["params"],
                                 [role] if role else [], r["sample_url"],
                                 resp_body or (json.dumps(body) if body else ""), source)


def _register_endpoint_obj(store: Store, ep: "Endpoint", role: str) -> int:
    r = ep.to_row()
    body_s = json.dumps(r["sample_body"]) if r["sample_body"] is not None else ""
    return store.upsert_endpoint(r["method"], r["template"], r["params"],
                                 [role] if role else [], r["sample_url"],
                                 body_s, ep.source)


async def _gather_surface(cfg: ScanConfig, probe_ident: Identity) -> list[dict[str, Any]]:
    """Collect concrete requests + endpoint templates from static sources."""
    surface: list[dict[str, Any]] = []
    base = cfg.target

    # OpenAPI
    spec = await openapi.fetch_spec(probe_ident.client, base, cfg.discovery.openapi_paths)
    if spec:
        for ep in openapi.parse_spec(spec):
            url = urljoin(base + "/", ep["raw_path"].lstrip("/"))
            # instantiate with examples if present
            concrete = url
            for name, ex in ep.get("examples", {}).items():
                concrete = concrete.replace("{" + name + "}", str(ex))
            has_unfilled = "{" in concrete
            surface.append({"method": ep["method"], "url": url,
                            "concrete": None if has_unfilled else concrete,
                            "body": None, "source": "openapi",
                            "template_only": has_unfilled,
                            "endpoint": Endpoint.from_openapi(ep["method"], url, ep["params"])})

    # imports (ReconSpider/katana/gau/... ) + HAR + Postman
    for f in cfg.discovery.import_files:
        try:
            for r in import_sources.load_import(f):
                surface.append({**r, "concrete": r["url"], "template_only": False})
        except Exception:
            pass
    for f in cfg.discovery.har_files:
        try:
            for r in har_import.load_har(f):
                surface.append({**r, "concrete": r["url"], "template_only": False})
        except Exception:
            pass
    for f in getattr(cfg.discovery, "postman_files", []):
        try:
            for r in har_import.load_postman(f):
                surface.append({**r, "concrete": r["url"], "template_only": False})
        except Exception:
            pass

    # static JS: fetch root, pull script srcs, extract endpoints
    try:
        r = await probe_ident.client.get(base, timeout=10)
        scripts = static_js.extract_script_srcs(r.text, base)
        eps = static_js.extract_endpoints(r.text)
        for s in list(scripts)[:20]:
            try:
                js = await probe_ident.client.get(s, timeout=10)
                eps |= static_js.extract_endpoints(js.text)
            except Exception:
                pass
        for ep in eps:
            url = urljoin(base + "/", ep.lstrip("/"))
            has_var = "{" in url or ":" in url.split("//", 1)[-1]
            surface.append({"method": "GET", "url": url,
                            "concrete": None if has_var else url,
                            "body": None, "source": "static_js",
                            "template_only": has_var})
    except Exception:
        pass

    # GraphQL introspection — register id-bearing operations as endpoints with an
    # explicit body id-slot so they appear in the surface and can be substituted.
    try:
        ops = await graphql.discover_graphql(probe_ident.client, base,
                                             cfg.discovery.graphql_paths)
        for op in ops:
            ep = Endpoint(method="POST", skeleton_url=op["url"],
                          slots=[Slot(loc="body", name=op["id_arg"],
                                      type=None, json_path="$.variables.v", id_like=True)],
                          sample_body=op["body"], source="graphql")
            surface.append({"method": "POST", "url": op["url"], "concrete": None,
                            "body": op["body"], "source": "graphql",
                            "template_only": True, "endpoint": ep})
    except Exception:
        pass

    # seed paths
    for p in cfg.discovery.seed_paths:
        url = urljoin(base + "/", p.lstrip("/"))
        surface.append({"method": "GET", "url": url, "concrete": url,
                        "body": None, "source": "seed", "template_only": False})
    return surface


async def run_discover(cfg: ScanConfig) -> str:
    store = Store.new_run()
    store.set_meta("target", cfg.target)
    scope = Scope(cfg)
    limiter = RateLimiter(cfg.rate.rps, cfg.rate.concurrency)
    idents = {r.name: build_identity(r, cfg.target, cfg.rate.timeout) for r in cfg.roles}
    for r in cfg.roles:
        store.upsert_role(r.name, r.level, r.tenant,
                          r.auth.type if r.auth else "anon")
    for ident in idents.values():
        await ident.ensure_ready()

    # stash each role's live token so harvest can decode JWT identity claims
    # (a login_flow/oauth provider only has a token AFTER ensure_ready()).
    for role in cfg.roles:
        tok = _current_token(idents[role.name])
        if tok:
            store.set_meta(f"token:{role.name}", tok)

    probe = idents.get(next(iter(idents)))
    # prefer a low/anon identity to fetch public spec; fall back to any
    probe = idents.get("anon") or probe

    try:
        surface = await _gather_surface(cfg, probe)

        # browser crawl per authed role (captures runtime XHR + bodies)
        if cfg.discovery.use_browser:
            from .discovery import browser_crawler
            for role in cfg.roles:
                ident = idents[role.name]
                headers, cookies = _auth_material(ident)
                captured = await browser_crawler.crawl(
                    cfg.target, headers, cookies, scope.in_origin,
                    cfg.discovery.seed_paths, max_pages=cfg.discovery.crawl_depth * 8)
                for c in captured:
                    ok, _ = scope.allowed(c["method"], c["url"])
                    if not ok:
                        continue
                    body = _parse_body(c.get("body"), c.get("content_type", ""))
                    store.log_request(role.name, c["method"], c["url"], {},
                                      c.get("body"), c["status"], {},
                                      c.get("resp_body", ""), c.get("content_type", ""),
                                      0, "crawl")
                    _register_endpoint(store, c["method"], c["url"], body,
                                       role.name, "crawl", c.get("resp_body", ""))

        # probe GET endpoints from static surface as each role (records bodies)
        get_targets = []
        seen = set()
        for s in surface:
            # always register the template (prefer typed Endpoint from openapi)
            if s.get("endpoint") is not None:
                _register_endpoint_obj(store, s["endpoint"], "")
            else:
                tmpl_url = s["concrete"] or s["url"]
                _register_endpoint(store, s["method"], tmpl_url, s.get("body"), "", s["source"])
            if s["method"] == "GET" and s.get("concrete") and not s["template_only"]:
                key = s["concrete"]
                if key not in seen:
                    seen.add(key)
                    get_targets.append(s)

        for role in cfg.roles:
            ident = idents[role.name]
            for s in get_targets:
                res = await _send_and_record(store, scope, limiter, ident,
                                             "GET", s["concrete"], s.get("body"),
                                             s["source"])
                if res:
                    # request body is s["body"] (None for GET); response goes to resp_body
                    _register_endpoint(store, "GET", s["concrete"], s.get("body"),
                                       role.name, s["source"], res["body"])
    finally:
        await asyncio.gather(*(i.aclose() for i in idents.values()))
    store.set_meta("discover_done", "1")
    return str(store.path)


def _current_token(ident: Identity) -> Optional[str]:
    """The live bearer token a ready identity carries (static or logged-in)."""
    p = ident.provider
    for attr in ("token", "_token"):
        t = getattr(p, attr, None)
        if t:
            return t
    return None


def _auth_material(ident: Identity) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Extract headers + cookies for the browser context from a ready identity."""
    probe = Request("GET", "http://x/")
    applied = ident.prepare(probe)
    headers = {k: v for k, v in applied.headers.items() if k.lower() != "host"}
    cookies = []
    for c in ident.client.cookies.jar:
        cookies.append({"name": c.name, "value": c.value,
                        "domain": c.domain or "", "path": c.path or "/"})
    return headers, cookies


# harvest/test are defined in pipeline_harvest / pipeline_test to keep files small
from .engine.harvest import run_harvest  # noqa: E402,F401
from .engine.testing import run_test      # noqa: E402,F401
