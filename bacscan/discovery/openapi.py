"""OpenAPI / Swagger discovery.

Probes common spec locations, parses paths+methods+parameters into endpoint
descriptors, and pulls example values so templated paths can be instantiated.
"""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Optional

import yaml

# fetch(method, url, json_body=None) -> Response|None — the caller's scope-gated,
# rate-limited sender. Discovery never touches a raw HTTP client.
Fetch = Callable[..., Awaitable[Any]]


def _load_spec_text(text: str, content_type: str, url: str) -> Optional[dict]:
    try:
        if "json" in content_type or url.endswith(".json"):
            return json.loads(text)
        if "yaml" in content_type or url.endswith((".yaml", ".yml")):
            return yaml.safe_load(text)
        return json.loads(text)
    except Exception:
        return None


async def fetch_spec(fetch: Fetch, base: str, paths: list[str]) -> Optional[dict]:
    for p in paths:
        url = base.rstrip("/") + p
        try:
            r = await fetch("GET", url)
            if r is None or r.status != 200:
                continue
            data = _load_spec_text(r.text, r.content_type or "", url)
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
                return data
        except Exception:
            continue
    return None


def _param_type(schema: dict) -> Optional[str]:
    fmt = schema.get("format")
    if fmt == "uuid":
        return "uuid"
    t = schema.get("type")
    if t == "integer":
        return "int"
    if t == "string":
        return "slug"
    return None


def parse_spec(spec: dict) -> list[dict[str, Any]]:
    """Return endpoint descriptors: method, template, params, example path-values."""
    endpoints: list[dict[str, Any]] = []
    paths = spec.get("paths", {})
    for raw_path, item in paths.items():
        # normalise {name} -> keep name; we also record a type map
        for method, op in item.items():
            if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                continue
            params = []
            examples: dict[str, Any] = {}
            for prm in op.get("parameters", []):
                loc = prm.get("in")
                name = prm.get("name")
                schema = prm.get("schema", {})
                ptype = _param_type(schema)
                ex = prm.get("example") or schema.get("example") or schema.get("default")
                if loc in ("path", "query"):
                    params.append({"loc": loc, "name": name, "type": ptype,
                                   "id_like": loc == "path" or _looks_id(name)})
                    if ex is not None:
                        examples[name] = ex
            # request body id-ish fields
            body_schema = (op.get("requestBody", {}).get("content", {})
                           .get("application/json", {}).get("schema", {}))
            for fname, fschema in _schema_fields(body_schema, spec):
                if _looks_id(fname):
                    params.append({"loc": "body", "name": fname,
                                   "json_path": f"$.{fname}",
                                   "type": _param_type(fschema), "id_like": True})
            endpoints.append({
                "method": method.upper(),
                "template": _openapi_template(raw_path),
                "raw_path": raw_path,
                "params": params,
                "examples": examples,
                "source": "openapi",
            })
    return endpoints


def _openapi_template(path: str) -> str:
    """Convert /api/users/{uid} -> /api/users/{int} is NOT done here (type unknown);
    we keep the named form and let the harvester fill by position/type later.
    But to match our value-typed templates we use a type-neutral {var}."""
    import re
    return re.sub(r"\{[^}]+\}", "{var}", path)


def _looks_id(name: Optional[str]) -> bool:
    if not name:
        return False
    import re
    return bool(re.search(r"(^|_)(id|uuid|owner|user|account|group|tenant|member|doc|order)",
                          name, re.I))


def _resolve_ref(spec: dict, ref: str) -> dict:
    node: Any = spec
    for part in ref.lstrip("#/").split("/"):
        node = node.get(part, {})
    return node if isinstance(node, dict) else {}


def _schema_fields(schema: dict, spec: dict) -> list[tuple[str, dict]]:
    if "$ref" in schema:
        schema = _resolve_ref(spec, schema["$ref"])
    props = schema.get("properties", {})
    return list(props.items())
