"""Scan-result import paths: recon dumps (text/JSONL/JSON), HAR, Postman, OpenAPI.

Regression coverage for a previously untested surface — the three loaders the
pipeline calls to ingest a pre-mapped attack surface instead of re-crawling.
All normalise to {method, url, body, source}.
"""
from __future__ import annotations

import json

import pytest

from bacscan.discovery import har_import, import_sources, openapi


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


# ---------------------------------------------------------------- import_sources

def test_import_plain_text(tmp_path):
    p = _write(tmp_path, "urls.txt", "\n".join([
        "# comment",
        "https://t.example/api/users/1",
        "POST https://t.example/api/login",
        "https://t.example/api/orders/9",
        "not a url",
        "",
    ]))
    rows = import_sources.load_import(p)
    got = {(r["method"], r["url"]) for r in rows}
    assert ("GET", "https://t.example/api/users/1") in got
    assert ("POST", "https://t.example/api/login") in got          # METHOD URL form
    assert len(rows) == 3                                           # comment + junk dropped


def test_import_katana_jsonl(tmp_path):
    p = _write(tmp_path, "katana.jsonl", "\n".join([
        json.dumps({"request": {"method": "GET", "endpoint": "https://t.example/api/a/1"}}),
        json.dumps({"request": {"method": "DELETE", "endpoint": "https://t.example/api/a/2",
                                "body": json.dumps({"id": 2})}}),
        json.dumps({"url": "https://t.example/api/b/3"}),          # generic url key
    ]))
    by = {(r["method"], r["url"]): r for r in import_sources.load_import(p)}
    assert ("GET", "https://t.example/api/a/1") in by
    assert ("DELETE", "https://t.example/api/a/2") in by           # method honored
    assert by[("DELETE", "https://t.example/api/a/2")]["body"] == {"id": 2}  # stringified body parsed
    assert ("GET", "https://t.example/api/b/3") in by


def test_import_json_array_and_wrapper(tmp_path):
    arr = _write(tmp_path, "arr.json", json.dumps([
        "https://t.example/api/c/1",
        {"method": "put", "url": "https://t.example/api/c/2"},
        {"endpoint": "https://t.example/api/c/3"},
    ]))
    by = {(r["method"], r["url"]) for r in import_sources.load_import(arr)}
    assert ("GET", "https://t.example/api/c/1") in by
    assert ("PUT", "https://t.example/api/c/2") in by              # method upper-cased
    assert ("GET", "https://t.example/api/c/3") in by             # endpoint key

    wrap = _write(tmp_path, "wrap.json",
                  json.dumps({"urls": ["https://t.example/api/d/1", "https://t.example/api/d/2"]}))
    assert len(import_sources.load_import(wrap)) == 2


def test_import_dedupes(tmp_path):
    p = _write(tmp_path, "dup.txt", "\n".join([
        "https://t.example/api/x/1",
        "https://t.example/api/x/1",
        "GET https://t.example/api/x/1",
    ]))
    assert len(import_sources.load_import(p)) == 1


# ------------------------------------------------------------------------- HAR

def test_har_bodies_and_skips(tmp_path):
    p = _write(tmp_path, "cap.har", json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "https://t.example/api/me"}},
        {"request": {"method": "POST", "url": "https://t.example/api/orders",
                     "postData": {"text": json.dumps({"item": 5})}}},
        {"request": {"method": "POST", "url": "https://t.example/api/form",
                     "postData": {"text": "a=1&b=2"}}},
        {"request": {}},                                           # no url -> skipped
    ]}}))
    by = {(r["method"], r["url"]): r for r in har_import.load_har(p)}
    assert ("GET", "https://t.example/api/me") in by
    assert by[("POST", "https://t.example/api/orders")]["body"] == {"item": 5}   # json
    assert by[("POST", "https://t.example/api/form")]["body"] == "a=1&b=2"       # kept as text
    assert len(by) == 3


def test_postman_nested(tmp_path):
    p = _write(tmp_path, "col.json", json.dumps({"item": [
        {"name": "folder", "item": [
            {"name": "me", "request": {"method": "GET",
                                       "url": {"raw": "https://t.example/api/me"}}},
        ]},
        {"name": "create", "request": {"method": "POST",
                                       "url": {"raw": "https://t.example/api/orders"},
                                       "body": {"raw": json.dumps({"item": 7})}}},
        {"name": "plain", "request": {"method": "GET", "url": "https://t.example/api/plain"}},
    ]}))
    by = {(r["method"], r["url"]): r for r in har_import.load_postman(p)}
    assert ("GET", "https://t.example/api/me") in by              # nested folder walked
    assert by[("POST", "https://t.example/api/orders")]["body"] == {"item": 7}
    assert ("GET", "https://t.example/api/plain") in by          # string-url form


# --------------------------------------------------------------------- OpenAPI

def test_openapi_parse_spec():
    spec = {"paths": {
        "/api/users/{uid}": {
            "get": {"parameters": [
                {"in": "path", "name": "uid", "schema": {"type": "integer"}, "example": 42}]},
            "delete": {"parameters": [
                {"in": "path", "name": "uid", "schema": {"type": "integer"}}]},
        },
        "/api/orders": {
            "get": {"parameters": [
                {"in": "query", "name": "owner_id", "schema": {"type": "integer"}}]},
            "post": {"requestBody": {"content": {"application/json": {"schema": {
                "type": "object",
                "properties": {"group_id": {"type": "integer"}, "note": {"type": "string"}}}}}}},
        },
    }}
    sig = {(e["method"], e["template"]): e for e in openapi.parse_spec(spec)}
    assert ("GET", "/api/users/{var}") in sig                     # path templated
    assert ("DELETE", "/api/users/{var}") in sig                  # method parsed
    assert sig[("GET", "/api/users/{var}")]["examples"]["uid"] == 42
    assert any(p["name"] == "uid" and p["id_like"]
               for p in sig[("GET", "/api/users/{var}")]["params"])
    assert any(p["name"] == "owner_id" and p["id_like"]
               for p in sig[("GET", "/api/orders")]["params"])
    body_ids = [p["name"] for p in sig[("POST", "/api/orders")]["params"]
                if p.get("loc") == "body"]
    assert body_ids == ["group_id"]                              # id field kept, "note" ignored
