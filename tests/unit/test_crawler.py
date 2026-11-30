"""Crawler tests: pure policy/helpers, plus a real browser against a tiny local SPA
(skipped when Chromium isn't installed)."""
from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from bacscan.discovery import browser_crawler as bc
from bacscan.discovery.static_js import extract_routes

# -- pure -------------------------------------------------------------------- #
_IN = lambda u: u.startswith("https://in/")                       # noqa: E731
_OK = lambda m, u: (("logout" not in u), "")                      # noqa: E731


def test_policy():
    def pol(m, u, read=False):
        return bc.request_policy(m, u, _IN, _OK, False, read)
    assert pol("GET", "https://in/a") == "auth"
    assert pol("POST", "https://in/a") == "block"
    assert pol("POST", "https://in/a", read=True) == "auth"
    assert pol("GET", "https://in/logout") == "block"
    assert pol("POST", "https://in/logout", read=True) == "block"
    assert pol("GET", "https://cdn/x") == "plain"
    assert pol("POST", "https://third/x") == "block"       # third-party writes too


def test_graphql_query_detection_is_conservative():
    q = lambda d: json.dumps({"query": d})                        # noqa: E731
    assert bc.is_graphql_query(q("query { a }"))
    assert bc.is_graphql_query(q("{ a }"))
    assert not bc.is_graphql_query(q("mutation { a }"))
    assert not bc.is_graphql_query(q("query A { a } mutation B { b }"))
    assert not bc.is_graphql_query(json.dumps({"extensions": {"persistedQuery": {}}}))
    assert not bc.is_graphql_query(json.dumps([{"query": "{a}"}, {"query": "mutation{b}"}]))
    assert not bc.is_graphql_query("") and not bc.is_graphql_query("[]")


def test_page_urls():
    assert bc.normalize_page_url("https://in/a#top") == "https://in/a"
    assert bc.normalize_page_url("https://in/#/things/1") == "https://in/#/things/1"
    assert bc.page_template("https://in/t/1") == bc.page_template("https://in/t/2")
    assert bc.page_template("https://in/#/t/1") == bc.page_template("https://in/#/t/2")
    assert bc.page_template("https://in/t/1") != bc.page_template("https://in/u/1")


def test_click_deny_matches_whole_words():
    assert bc.click_denied("Delete item") and bc.click_denied("Log out")
    assert bc.click_denied("Pay now")
    assert not bc.click_denied("Payments") and not bc.click_denied("Confirmed orders")


def test_routes():
    js = '''[{path:"/things/:id",x:1},{path:"settings"},{d:"M0 0h24"},{path:"M12 2L2 7"},
            {path:"*"},{path:"/a.svg"}];navigate("/reports/all");l({to:"/help"})'''
    assert extract_routes(js) == {"/things/:id", "/settings", "/reports/all", "/help"}
    ids: dict = {}
    bc.collect_ids('{"items":[{"id":7},{"id":8}]}', ids, "things")
    assert bc.fill_route("/things/:id", ids) == "/things/7"
    assert bc.fill_route("/others/:id", ids) is None
    assert bc.fill_route("/settings", ids) == "/settings"


def test_rows_are_sampled_controls_are_not():
    rows = [{"key": f"r{i}", "label": f"r{i}", "group": "g", "control": False} for i in range(5)]
    assert bc.rank_candidates(rows, set(), {"g": 2}) == []
    ctl = [{**r, "control": True} for r in rows]
    assert len(bc.rank_candidates(ctl, set(), {"g": 2})) == 5


# -- real browser ------------------------------------------------------------ #
APP_JS = """
const routes=[{path:"/lazy-only"},{path:"/things/:id"}];
const $=(h)=>{document.getElementById('app').innerHTML=h};
const api=(p,o)=>fetch(API+p,o).then(r=>r.json()).catch(()=>({}));
function render(){
  const p=location.pathname;
  if(p=='/lazy-only'){api('/api/from-route-table');$('lazy');return}
  if(p.startsWith('/things/')){api('/api/things'+p.slice(7)+'/detail');$('thing');return}
  if(location.hash=='#/hashpage'){api('/api/from-hash-route');$('hash');return}
  $(`<aside><div class="n" style="cursor:pointer" onmousedown="0" id=n1>A</div>
     <div class="n" style="cursor:pointer" id=n2>B</div>
     <div class="n" style="cursor:pointer" id=n3>C</div></aside>
     <a href="#/hashpage">hash</a>
     <table><tbody>${[1,2,3,4,5,6].map(i=>`<tr style="cursor:pointer" data-i=${i}><td>row ${i}</td><td><button>Delete</button></td></tr>`).join('')}</tbody></table>
     <button id=tab role=tab>Payments</button><button id=dlg>Edit</button>
     <button id=gone>Delete everything</button><button id=tp>Share</button>
     <button id=redir>Other</button><button id=rlog>Again</button><button id=gq>Graph</button>
     <input type=search id=s placeholder="Search">
     <div id=modal></div><div style="height:3000px"></div>`);
  api('/api/things');
  for(const n of ['n1','n2','n3']) document.getElementById(n).addEventListener('click',()=>api('/api/nav-'+n));
  document.querySelectorAll('tr').forEach(t=>t.addEventListener('click',()=>{history.pushState({},'', '/things/'+t.dataset.i);render()}));
  tab.onclick=()=>api('/api/payments'); gone.onclick=()=>api('/api/never');
  dlg.onclick=()=>{modal.innerHTML='<div role=dialog><form><input name=title><button id=save>Save</button></form></div>';
    save.onclick=(e)=>{e.preventDefault();api('/api/things/1',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({title:document.querySelector('[name=title]').value})})}};
  tp.onclick=()=>{fetch(THIRD+'/collect',{method:'POST',mode:'no-cors',body:'x'}).catch(()=>0);fetch(THIRD+'/px',{mode:'no-cors'}).catch(()=>0)};
  redir.onclick=()=>api('/api/redirect-out'); rlog.onclick=()=>api('/api/redirect-away');
  gq.onclick=()=>api('/graphql',{method:'POST',body:JSON.stringify({query:'{ me { id } }'})});
  s.onkeydown=(e)=>{if(e.key=='Enter')api('/api/search?q='+s.value)};
  let scrolled=0; addEventListener('scroll',()=>{if(!scrolled++)api('/api/page2')});
}
setInterval(()=>fetch(API+'/api/poll').catch(()=>0),150);          // never network-idle
addEventListener('popstate',render); addEventListener('hashchange',render);
new WebSocket(API.replace('http','ws')+'/ws');
fetch(API+'/api/auth/refresh',{method:'POST',credentials:'include'}).then(r=>r.json())
  .then(t=>{ if(t.accessToken=='CURRENT') render(); else $('please log in') });
"""


class _Server:
    def __init__(self):
        self.hits: list = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _go(self):
                p = urlparse(self.path).path
                n = int(self.headers.get("Content-Length") or 0)
                if n:
                    self.rfile.read(n)
                outer.hits.append((self.command, p, self.headers.get("Authorization"),
                                   self.headers.get("Upgrade")))
                self.send_response(302 if "redirect" in p else 200)
                if p == "/api/redirect-out":
                    self.send_header("Location", outer.third + "/stolen")
                if p == "/api/redirect-away":
                    self.send_header("Location", "/api/logout")
                if p == "/app.js":
                    ct, body = "application/javascript", APP_JS.replace(
                        "API", json.dumps(outer.api)).replace("THIRD", json.dumps(outer.third))
                elif p.startswith(("/api", "/graphql")):
                    ct, body = "application/json", '[{"id":1},{"id":2}]'
                else:
                    ct = "text/html"
                    body = "<html><body><div id=app></div><script src=/app.js></script></body></html>"
                b = body.encode()
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(b)))
                if self.headers.get("Origin"):
                    self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                    self.send_header("Access-Control-Allow-Credentials", "true")
                    self.send_header("Access-Control-Allow-Headers", "content-type,authorization")
                    self.send_header("Access-Control-Allow-Methods", "GET,POST,PUT")
                self.end_headers()
                self.wfile.write(b)

            do_GET = do_POST = do_PUT = do_DELETE = do_OPTIONS = _go

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}"
        self.api = self.third = self.url


class _Limiter:
    n = 0

    async def __aenter__(self):
        self.n += 1

    async def __aexit__(self, *a):
        return False


def _chromium() -> bool:
    if not bc.HAVE_PLAYWRIGHT:
        return False

    async def go():
        async with bc.async_playwright() as pw:
            await (await pw.chromium.launch()).close()
    try:
        asyncio.run(go())
        return True
    except Exception:
        return False


@pytest.fixture(scope="module")
def result():
    """One crawl of a UI whose API is on a separate in-scope origin."""
    if not _chromium():
        pytest.skip("Chromium not installed")
    ui, api, third = _Server(), _Server(), _Server()
    for s in (ui, api):
        s.api, s.third = api.url, third.url
    stats: dict = {}
    lim = _Limiter()
    cap = asyncio.run(bc.crawl(
        api.url, {"Authorization": "Bearer CURRENT"}, [],
        lambda u: u.startswith((ui.url + "/", api.url + "/")) or u in (ui.url, api.url),
        lambda m, u: ("logout" not in u, ""), [], max_pages=15, start_urls=[ui.url + "/"],
        max_seconds=90, limiter=lim, stats=stats,
        is_read=lambda m, u, b: u.endswith("/graphql") and bc.is_graphql_query(b),
        fulfill={api.url + "/api/auth/refresh": {"accessToken": "CURRENT"}}))
    yield {"cap": cap, "stats": stats, "ui": ui, "api": api, "third": third, "lim": lim}
    for s in (ui, api, third):
        s.srv.shutdown()


@pytest.mark.parametrize("path", [
    "/api/things", "/api/from-route-table", "/api/from-hash-route", "/api/nav-n1",
    "/api/nav-n2", "/api/nav-n3", "/api/payments", "/api/search", "/api/page2",
    "/api/things/1/detail", "/graphql"])
def test_reaches(result, path):
    got = {urlparse(c["url"]).path: c for c in result["cap"] if not c["blocked"]}
    assert path in got, sorted(got)
    assert got[path]["resp_body"]


def test_write_is_recorded_with_body_but_never_sent(result):
    w = [c for c in result["cap"] if c["blocked"] and c["method"] == "PUT"]
    assert w and json.loads(w[0]["body"]) == {"title": "test"}
    for s in ("ui", "api", "third"):
        sent = [h for h in result[s].hits if h[0] not in ("GET", "OPTIONS", "HEAD")
                and h[1] != "/graphql"]
        assert sent == []


def test_no_credentials_or_redirects_leak(result):
    assert all(h[2] is None for h in result["third"].hits)
    assert not any(h[1] == "/stolen" for h in result["third"].hits)
    assert any(h[1] == "/api/redirect-out" for h in result["api"].hits)
    assert any(h[1] == "/api/redirect-away" for h in result["api"].hits)
    assert not any("logout" in h[1] for h in result["api"].hits)
    assert not any(h[3] for s in ("ui", "api") for h in result[s].hits)   # no websocket
    assert not any(h[1] == "/api/never" for h in result["api"].hits)      # denied label


def test_in_scope_requests_are_authed_paced_and_refresh_is_not_spent(result):
    reads = [h for h in result["api"].hits if h[0] == "GET"]
    assert reads and all(h[2] == "Bearer CURRENT" for h in reads)
    assert not any(h[1] == "/api/auth/refresh" for h in result["api"].hits)
    assert result["lim"].n >= len(reads)


def test_assets_are_not_endpoints_and_skipped_origins_are_reported(result):
    assert not any(c["url"].endswith("/app.js") for c in result["cap"])
    assert result["third"].url in result["stats"]["skipped_origins"]


def test_truncation_is_reported():
    if not _chromium():
        pytest.skip("Chromium not installed")
    s = _Server()
    stats: dict = {}
    asyncio.run(bc.crawl(s.url, {}, [], lambda u: u.startswith(s.url),
                         lambda m, u: (True, ""), ["/a", "/b", "/c"], max_pages=1,
                         clicks_per_page=0, stats=stats))
    s.srv.shutdown()
    assert stats["pages"] == 1 and "page budget" in stats["truncated"]


def test_discover_pipeline_crawls_separate_ui_origin(tmp_path, monkeypatch):
    if not _chromium():
        pytest.skip("Chromium not installed")
    from bacscan.config import ScanConfig
    from bacscan.pipeline import run_discover
    from bacscan.store import Store
    monkeypatch.chdir(tmp_path)
    ui, api = _Server(), _Server()
    ui.api = api.url
    cfg = ScanConfig.model_validate({
        "target": api.url, "scope": {"origins": [api.url, ui.url]},
        "rate": {"rps": 200, "concurrency": 8},
        "discovery": {"crawl_urls": [ui.url + "/"], "crawl_max_pages": 4, "openapi_paths": []},
        "roles": [{"name": "u", "level": 10, "auth": {
            "type": "bearer", "token": "CURRENT", "refresh": {
                "url": "/api/auth/refresh", "token_json_path": "accessToken",
                "cookies": {"rt": "1"}}}}]})
    path = asyncio.run(run_discover(cfg))
    for s in (ui, api):
        s.srv.shutdown()
    assert str(tmp_path) in str(path) or "runs" in str(path)
    store = Store.latest()
    tmpls = {r["template"] for r in store.db.execute("SELECT template FROM endpoints")}
    assert any(t.endswith("/detail") for t in tmpls) and any("payments" in t for t in tmpls)
    assert json.loads(store.get_meta("crawl:u"))["pages"] >= 1
