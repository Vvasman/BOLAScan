"""Unit tests for short-lived bearer renewal via a refresh endpoint.

Covers the SPA+API pattern: a short-lived access token (bearer header) renewed
by a refresh endpoint that authenticates with a refresh cookie and returns a new
token in its JSON body. The security-critical property is that a server which
ROTATES the refresh cookie on each use (single-use refresh tokens with
reuse-detection) is never handed the same refresh token twice — otherwise a
long scan would revoke its own sessions.
"""
from __future__ import annotations

import asyncio
import time

import jwt as pyjwt

import bacscan.auth.providers as providers
from bacscan.auth.factory import build_provider
from bacscan.config import BearerAuth, Role, TokenRefresh


class _FakeResp:
    def __init__(self, status, json_body, cookies):
        self.status_code = status
        self._json = json_body
        self.cookies = cookies            # dict supports .get(name)

    def json(self):
        return self._json


class _FakeClient:
    """Stand-in for httpx.AsyncClient used only inside BearerProvider.refresh."""
    calls: list = []
    queue: list = []

    def __init__(self, *a, **k):
        self.cookies = dict(k.get("cookies") or {})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def request(self, method, url, json=None):
        _FakeClient.calls.append({"method": method, "url": url,
                                  "json": json, "cookies": self.cookies})
        return _FakeClient.queue.pop(0)


def _tok():
    return pyjwt.encode({"sub": "u1", "exp": int(time.time()) + 900}, "s",
                        algorithm="HS256")


def test_refresh_renews_token_and_is_reuse_safe(monkeypatch):
    monkeypatch.setattr(providers.httpx, "AsyncClient", _FakeClient)
    _FakeClient.calls.clear()
    t1, t2 = _tok(), _tok()
    _FakeClient.queue = [
        _FakeResp(200, {"accessToken": t1}, {"refreshToken": "ROT2"}),
        _FakeResp(200, {"accessToken": t2}, {"refreshToken": "ROT3"}),
    ]
    p = providers.BearerProvider(
        "OLD", refresh={"url": "/api/auth/refresh", "method": "POST",
                        "token_json_path": "accessToken",
                        "cookies": {"refreshToken": "RT1"}},
        target="https://x")

    assert asyncio.run(p.refresh(None)) is True
    assert p.token == t1                                   # token renewed
    assert _FakeClient.calls[0]["url"] == "https://x/api/auth/refresh"
    assert _FakeClient.calls[0]["cookies"] == {"refreshToken": "RT1"}
    assert p._rt_val == "ROT2"                             # rotation captured

    assert asyncio.run(p.refresh(None)) is True
    assert p.token == t2
    # the SECOND refresh must use the rotated cookie, never replay the original
    assert _FakeClient.calls[1]["cookies"] == {"refreshToken": "ROT2"}


def test_refresh_without_config_is_noop():
    p = providers.BearerProvider("OLD")
    assert asyncio.run(p.refresh(None)) is False


def test_refresh_server_error_keeps_old_token(monkeypatch):
    monkeypatch.setattr(providers.httpx, "AsyncClient", _FakeClient)
    _FakeClient.calls.clear()
    _FakeClient.queue = [_FakeResp(401, {"message": "Invalid refresh token"}, {})]
    p = providers.BearerProvider(
        "OLD", refresh={"url": "/api/auth/refresh", "token_json_path": "accessToken",
                        "cookies": {"refreshToken": "RT1"}},
        target="https://x")
    assert asyncio.run(p.refresh(None)) is False
    assert p.token == "OLD"                                # unchanged on failure


def test_factory_wires_refresh_from_config():
    role = Role(name="a", auth=BearerAuth(
        token="T", refresh=TokenRefresh(url="/api/auth/refresh",
                                        token_json_path="accessToken",
                                        cookies={"refreshToken": "RT1"})))
    prov = build_provider(role, "https://x")
    assert isinstance(prov, providers.BearerProvider)
    assert prov.refresh_cfg["url"] == "/api/auth/refresh"
    assert prov._rt_name == "refreshToken" and prov._rt_val == "RT1"
    assert prov.target == "https://x"


def test_refused_refresh_token_is_never_re_presented(monkeypatch):
    monkeypatch.setattr(providers.httpx, "AsyncClient", _FakeClient)
    _FakeClient.calls.clear()
    _FakeClient.queue = [_FakeResp(429, {}, {}), _FakeResp(401, {}, {})]
    p = providers.BearerProvider("OLD", refresh={"url": "https://x/r", "token_json_path": "t",
                                                 "cookies": {"rt": "1"}})
    assert asyncio.run(p.refresh(None)) is False      # throttled: may be retried
    assert asyncio.run(p.refresh(None)) is False      # refused: final
    assert "401" in p.refresh_error
    assert asyncio.run(p.refresh(None)) is False
    assert len(_FakeClient.calls) == 2


# -- against a real local server (a fake client cannot catch cookie mistakes) ---- #
import json  # noqa: E402
import os  # noqa: E402
import stat  # noqa: E402
import threading  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

import pytest  # noqa: E402

from bacscan.config import load_config  # noqa: E402


class _Rotating:
    """Single-use refresh tokens; any replay revokes the whole family."""
    def __init__(self, ttl=900):
        self.live, self.spent, self.n, self.log = {"RT0"}, set(), 0, []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _out(self, code, obj, cookies=()):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                for c in cookies:
                    self.send_header("Set-Cookie", c)
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self._out(401, {})

            def do_POST(self):
                rt = (self.headers.get("Cookie") or "").partition("rt=")[2]
                if rt in outer.spent:
                    outer.live.clear()
                    outer.spent.clear()
                    outer.log.append("reuse")
                    return self._out(401, {})
                if rt not in outer.live:
                    outer.log.append("invalid")
                    return self._out(401, {})
                outer.live.remove(rt)
                outer.spent.add(rt)
                outer.n += 1
                new = f"RT{outer.n}"
                outer.live.add(new)
                outer.log.append("ok")
                tok = pyjwt.encode({"sub": "u", "n": outer.n, "exp": int(time.time()) + ttl},
                                   "k" * 32, algorithm="HS256")
                self._out(200, {"t": tok}, [
                    "rt=; Path=/old; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                    f"rt={new}; Path=/; HttpOnly; SameSite=Strict"])

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"


@pytest.fixture
def rotating():
    s = _Rotating()
    yield s
    s.srv.shutdown()


def _write_cfg(tmp_path, url, rt="RT0"):
    f = tmp_path / "scan.yaml"
    f.write_text(json.dumps({"target": url, "roles": [{"name": "a", "auth": {
        "type": "bearer", "token": "OLD", "refresh": {
            "url": "/r", "token_json_path": "t", "cookies": {"rt": rt}}}}]}))
    return str(f)


def _prov(path):
    cfg = load_config(path)
    return build_provider(cfg.roles[0], cfg.target)


def test_rerunning_a_config_never_replays_a_spent_token(rotating, tmp_path):
    path = _write_cfg(tmp_path, rotating.url)
    for _ in range(3):                                  # three separate commands
        assert asyncio.run(_prov(path).refresh(None)) is True
    assert rotating.log == ["ok"] * 3
    assert _prov(path).token != "OLD"                   # renewed token is reused too
    mode = stat.S_IMODE(os.stat(path + ".session.json").st_mode)
    assert mode == 0o600
    # pasting a new token starts over instead of using the old session
    rotating.live.add("FRESH")
    p = _prov(_write_cfg(tmp_path, rotating.url, rt="FRESH"))
    assert p._rt_val == "FRESH" and p.token == "OLD"


def test_parallel_commands_share_the_rotation(rotating, tmp_path):
    path = _write_cfg(tmp_path, rotating.url)
    p1, p2 = _prov(path), _prov(path)                   # both loaded before any refresh
    assert asyncio.run(p1.refresh(None)) and asyncio.run(p2.refresh(None))
    assert rotating.log == ["ok", "ok"]


def test_refusal_is_remembered_across_runs(rotating, tmp_path):
    path = _write_cfg(tmp_path, rotating.url)
    rotating.live.clear()
    assert asyncio.run(_prov(path).refresh(None)) is False
    p = _prov(path)
    assert p.refresh_refused and asyncio.run(p.refresh(None)) is False
    assert rotating.log == ["invalid"]


def test_concurrent_refreshes_spend_one_rotation(rotating, tmp_path):
    p = _prov(_write_cfg(tmp_path, rotating.url))

    async def go():
        return await asyncio.gather(*(p.refresh(None) for _ in range(8)))
    assert all(asyncio.run(go())) and rotating.log == ["ok"]


def test_ordinary_401_on_in_date_token_spends_nothing(rotating, tmp_path):
    from bacscan.auth.base import Request
    from bacscan.auth.factory import build_identity
    path = _write_cfg(tmp_path, rotating.url)
    asyncio.run(_prov(path).refresh(None))
    cfg = load_config(path)

    async def go():
        ident = build_identity(cfg.roles[0], cfg.target)
        for _ in range(5):
            assert (await ident.send(Request("GET", rotating.url + "/denied"))).status == 401
        await ident.aclose()
    asyncio.run(go())
    assert rotating.log == ["ok"]


def test_scan_stops_and_reports_when_refresh_is_refused(tmp_path, monkeypatch):
    from bacscan.config import ScanConfig
    from bacscan.pipeline import run_full
    from bacscan.store import Store
    monkeypatch.chdir(tmp_path)
    srv = _Rotating()
    hits = []

    tok = pyjwt.encode({"sub": "u", "exp": int(time.time()) + 33}, "k" * 32, algorithm="HS256")
    tok2 = pyjwt.encode({"sub": "v", "exp": int(time.time()) + 900}, "k" * 32, algorithm="HS256")

    class App(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(self.path)
            ok = bool(self.headers.get("Authorization"))
            b = json.dumps({"id": 5, "p": self.path}).encode()
            self.send_response(200 if ok else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    app = ThreadingHTTPServer(("127.0.0.1", 0), App)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{app.server_port}"
    srv.live.clear()                                    # every refresh will be refused
    cfg = ScanConfig.model_validate({
        "target": url, "rate": {"rps": 20, "concurrency": 2},
        "discovery": {"use_browser": False, "openapi_paths": [], "graphql_paths": [],
                      "seed_paths": [f"/api/o/{i}/x{i}" for i in range(30)]},
        "roles": [
            {"name": "hi", "level": 100, "auth": {"type": "bearer", "token": tok2}},
            {"name": "lo", "level": 10, "auth": {"type": "bearer", "token": tok, "refresh": {
                "url": srv.url + "/r", "token_json_path": "t", "cookies": {"rt": "RT0"}}}},
            {"name": "anon", "level": 0}]})
    asyncio.run(run_full(cfg))
    app.shutdown()
    srv.srv.shutdown()
    store = Store.latest()
    assert srv.log == ["invalid"]                       # asked once, not hammered
    assert store.get_meta("session_lost") == "lo" and store.get_meta("degraded") == "1"
    skipped = store.db.execute("SELECT COUNT(*) c FROM coverage WHERE status='skipped' AND "
                               "reason LIKE 'session lost%'").fetchone()["c"]
    assert skipped > 0
