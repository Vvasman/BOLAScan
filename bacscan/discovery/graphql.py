"""GraphQL discovery via introspection.

Finds a GraphQL endpoint, runs the introspection query, and extracts query/mutation
operations that take an id-like argument — the ones most likely to carry BOLA.
Each becomes a synthetic endpoint the engine can test by substituting a victim id
into the operation's variable (the request is always POST <graphql> with a JSON
body {query, variables}, so the id lives in a body slot).
"""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Optional

Fetch = Callable[..., Awaitable[Any]]

INTROSPECTION = {
    "query": "query{__schema{queryType{name}mutationType{name}"
             "types{name kind fields{name args{name type{name kind ofType{name kind}}}}}}}"
}

ID_ARG = ("id", "uuid", "userid", "user_id", "ownerid", "accountid", "orderid", "productid")


async def discover_graphql(fetch: Fetch, base: str,
                           paths: list[str]) -> list[dict[str, Any]]:
    """Return synthetic endpoint descriptors for id-bearing GraphQL operations."""
    for p in paths:
        url = base.rstrip("/") + p
        try:
            r = await fetch("POST", url, INTROSPECTION)
            if r is None or r.status != 200:
                continue
            data = (json.loads(r.text).get("data") or {}).get("__schema")
            if not data:
                continue
            return _operations(url, data)
        except Exception:
            continue
    return []


def _arg_type_name(arg: dict) -> Optional[str]:
    t = arg.get("type", {})
    return t.get("name") or t.get("ofType", {}).get("name")


def _type_fields(schema: dict) -> dict:
    return {t.get("name"): t for t in schema.get("types", []) if t.get("name")}


def _base_type_name(t: dict) -> Optional[str]:
    while t:
        if t.get("name"):
            return t["name"]
        t = t.get("ofType") or {}
    return None


def _arg_gql_type(arg: dict) -> str:
    """A GraphQL type literal usable in `query($v: <type>)`. Defaults to ID."""
    name = _base_type_name(arg.get("type") or {}) or "ID"
    return name


def _scalar_selection(types: dict, type_name: Optional[str]) -> str:
    """A depth-1 selection of scalar fields on the return type, so the query
    actually pulls data back (not just __typename)."""
    t = types.get(type_name or "")
    if not t or not t.get("fields"):
        return "__typename"
    scalars = []
    for f in t["fields"]:
        if f.get("args"):
            continue
        ft = f.get("type") or {}
        if (ft.get("kind") in ("SCALAR", "ENUM")
                or (ft.get("ofType") or {}).get("kind") in ("SCALAR", "ENUM")):
            scalars.append(f["name"])
    sel = " ".join(scalars[:8])
    return sel or "__typename"


def _operations(url: str, schema: dict) -> list[dict[str, Any]]:
    qname = (schema.get("queryType") or {}).get("name")
    types = _type_fields(schema)
    ops: list[dict[str, Any]] = []
    qtype = types.get(qname or "")
    for field in (qtype.get("fields") if qtype else []) or []:
        id_args = [a for a in (field.get("args") or [])
                   if a["name"].lower() in ID_ARG or "id" in a["name"].lower()]
        if not id_args:
            continue
        arg = id_args[0]
        gtype = _arg_gql_type(arg)
        ret = _base_type_name(field.get("type") or {})
        sel = _scalar_selection(types, ret)
        query = (f"query($v:{gtype}!){{{field['name']}({arg['name']}:$v){{{sel}}}}}")
        ops.append({
            "method": "POST", "url": url,
            "body": {"query": query, "variables": {"v": "{ID}"}},
            "op": field["name"], "id_arg": arg["name"], "source": "graphql",
            "graphql": True,
        })
    return ops
