"""GraphQL discovery via introspection.

Finds a GraphQL endpoint, runs the introspection query, and extracts query/mutation
operations that take an id-like argument — the ones most likely to carry BOLA.
Each becomes a synthetic endpoint the engine can test by substituting a victim id
into the operation's variable (the request is always POST <graphql> with a JSON
body {query, variables}, so the id lives in a body slot).
"""
from __future__ import annotations

from typing import Any, Optional

import httpx

INTROSPECTION = {
    "query": "query{__schema{queryType{name}mutationType{name}"
             "types{name kind fields{name args{name type{name kind ofType{name kind}}}}}}}"
}

ID_ARG = ("id", "uuid", "userid", "user_id", "ownerid", "accountid", "orderid", "productid")


async def discover_graphql(client: httpx.AsyncClient, base: str,
                           paths: list[str]) -> list[dict[str, Any]]:
    """Return synthetic endpoint descriptors for id-bearing GraphQL operations."""
    for p in paths:
        url = base.rstrip("/") + p
        try:
            r = await client.post(url, json=INTROSPECTION, timeout=10)
            if r.status_code != 200:
                continue
            data = r.json().get("data", {}).get("__schema")
            if not data:
                continue
            return _operations(url, data)
        except Exception:
            continue
    return []


def _arg_type_name(arg: dict) -> Optional[str]:
    t = arg.get("type", {})
    return t.get("name") or t.get("ofType", {}).get("name")


def _operations(url: str, schema: dict) -> list[dict[str, Any]]:
    qname = (schema.get("queryType") or {}).get("name")
    ops: list[dict[str, Any]] = []
    for typ in schema.get("types", []):
        if typ.get("name") != qname or typ.get("kind") != "OBJECT":
            continue
        for field in typ.get("fields") or []:
            id_args = [a["name"] for a in (field.get("args") or [])
                       if a["name"].lower() in ID_ARG or "id" in a["name"].lower()]
            if not id_args:
                continue
            arg = id_args[0]
            # build a parameterised operation; the id goes in a JSON body variable
            query = (f"query($v:ID!){{{field['name']}({arg}:$v){{__typename}}}}")
            ops.append({
                "method": "POST", "url": url,
                "body": {"query": query, "variables": {"v": "{ID}"}},
                "op": field["name"], "id_arg": arg, "source": "graphql",
                "graphql": True,
            })
    return ops
