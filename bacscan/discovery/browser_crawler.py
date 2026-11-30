"""Headless browser crawl (Playwright) — records runtime XHR/fetch per role.

This is the primary discovery source because it both (a) finds endpoints only
built at runtime (the thing static parsing misses) and (b) captures response
*bodies*, which the harvester needs to attribute object ownership.

How it reaches into a single-page app:
  * Routes come from anchors, the History API (pushState/replaceState, wherever a
    click leads), hash routes, and route tables found in the app's own scripts.
    Parameterised routes (/things/:id) are filled with ids seen in API responses.
  * Interaction is not limited to <button>: rows, tabs, menu items, disclosure
    widgets and anything with a pointer cursor are clicked, ranked so that
    data-loading controls go first and look-alike rows are only sampled.
  * Pages are scrolled (lazy lists), search boxes are used, and dialogs explored.
  * Budgets: pages, seconds, and pages per URL template — so one long list of
    records cannot consume the crawl. A budget that cuts a crawl short is REPORTED
    in `stats`, never silent.

Safety policy — enforced at the browser, for EVERY request the page makes:
  * the role's auth headers are attached ONLY to in-origin requests; third-party
    requests (CDNs, analytics) never see credentials. Redirects are handed back
    to the browser one hop at a time so each hop is judged again;
  * in-origin requests that the scope gate denies (logout, ...) are aborted;
  * state-changing requests are aborted, in-origin or not, unless mutations are
    explicitly allowed. A blocked in-origin write is still RECORDED (method, url,
    body) as a discovered endpoint. Only POSTs known to be reads are let through
    (`is_read`: GraphQL queries, user-declared read-only POSTs);
  * service workers are disabled and WebSockets never reach the server: both
    would carry traffic around the interception above;
  * in-origin requests go through the shared rate limiter.
"""
from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from ..model.templating import classify
from . import static_js

try:
    from playwright.async_api import async_playwright
    HAVE_PLAYWRIGHT = True
except Exception:  # pragma: no cover
    HAVE_PLAYWRIGHT = False


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# label words we never click even though writes are blocked at the network layer
# (a click can still change client-side state). Whole words only: "pay" must not
# suppress a "Payments" tab.
CLICK_DENY_RE = re.compile(
    r"\b(log ?out|sign ?out|log ?off|delete|remove|destroy|deactivate|unsubscribe|"
    r"pay|checkout|buy|purchase|confirm|submit order|place order)\b", re.I)
# controls that usually load more data
CLICK_PREFER_RE = re.compile(
    r"\b(view|details?|open|show|more|next|expand|load|all|edit|history|filter)\b", re.I)

PAGES_PER_TEMPLATE = 2
ROUTE_PARAM_RE = re.compile(r"^(?::\w+\??|\{\w+\}|\[\w+\]|\$\w+)$")
MAX_JS_BYTES = 8_000_000

_INIT_JS = """(() => {
  const seen = (window.__bacscan_routes = window.__bacscan_routes || []);
  for (const fn of ['pushState', 'replaceState']) {
    const orig = history[fn];
    history[fn] = function (s, t, url) {
      if (url) { try { seen.push(new URL(url, location.href).href); } catch (e) {} }
      return orig.apply(this, arguments);
    };
  }
})()"""

# Returns clickable candidates and tags each element with data-bacscan-id. Keys
# describe the control rather than the DOM node, so a re-render does not make the
# same control look new. Elements inside an open dialog take precedence.
_CANDIDATES_JS = """() => {
  const vis = e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e);
    return r.width > 2 && r.height > 2 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const dialogs = [...document.querySelectorAll('[role=dialog],[aria-modal=true],dialog[open]')].filter(vis);
  const root = dialogs.length ? dialogs[dialogs.length - 1] : document;
  const SEL = 'button,[role=button],[role=tab],[role=menuitem],[role=row],[role=option],' +
    '[role=treeitem],summary,tbody tr,[onclick],[aria-expanded],[aria-haspopup]';
  const picked = new Set([...root.querySelectorAll(SEL)]);
  let scanned = 0;
  for (const e of root.querySelectorAll('div,li,span,td,article,section,svg')) {
    if (++scanned > 4000) break;
    if (getComputedStyle(e).cursor !== 'pointer') continue;
    const p = e.parentElement;
    if (p && getComputedStyle(p).cursor === 'pointer') continue;   // outermost only
    if (e.closest('a[href],button,label,select')) continue;
    picked.add(e);
  }
  const out = []; let n = 0;
  document.querySelectorAll('[data-bacscan-id]').forEach(e => e.removeAttribute('data-bacscan-id'));
  for (const e of picked) {
    if (!vis(e) || e.disabled || e.matches('a[href]') || e.closest('a[href]')) continue;
    const role = e.getAttribute('role') || '', tag = e.tagName.toLowerCase();
    // navigation entries are each distinct destinations, never look-alike rows
    const control = tag === 'button' || tag === 'summary' || /^(button|tab|menuitem|option)$/.test(role) ||
      !!e.closest('nav,aside,header,[role=navigation],[role=menu],[role=tablist]');
    let hit = e, label;
    if (control) {
      label = [e.innerText, e.getAttribute('aria-label'), e.title, e.name, e.id].filter(Boolean).join(' ');
    } else {
      // a row may contain its own action buttons: judge and click a plain part of it
      hit = [...e.children].find(c => vis(c) && !c.querySelector('button,input,a,[role=button]') &&
              !c.matches('button,input,a,[role=button]')) || e;
      if (hit === e && e.querySelector('button,input,[role=button]')) continue;
      label = [e.getAttribute('aria-label'), e.title, hit.innerText].filter(Boolean).join(' ');
    }
    label = (label || '').trim().slice(0, 120);
    const par = e.parentElement;
    const group = [tag, role, String(e.className && e.className.baseVal === undefined ? e.className : ''),
                   par ? par.tagName + '.' + String(par.className) : ''].join('|');
    const id = String(n++);
    hit.setAttribute('data-bacscan-id', id);
    out.push({id, control, label, group, role, key: group + '#' + label, dialog: !!dialogs.length});
  }
  return out;
}"""

_LINKS_JS = """() => {
  const out = [...document.querySelectorAll('a[href],area[href]')].map(e => e.href);
  for (const e of document.querySelectorAll('[data-href],[data-url],[routerlink]')) {
    const v = e.getAttribute('data-href') || e.getAttribute('data-url') || e.getAttribute('routerlink');
    if (v) { try { out.push(new URL(v, location.href).href); } catch (x) {} }
  }
  for (const f of document.querySelectorAll('iframe[src]')) out.push(f.src);
  return out.concat(window.__bacscan_routes || []);
}"""

_SCROLL_JS = """() => {
  window.scrollTo(0, document.body ? document.body.scrollHeight : 0);
  let n = 0;
  for (const e of document.querySelectorAll('div,ul,main,section,tbody')) {
    if (n > 20) break;
    if (e.scrollHeight > e.clientHeight + 40 &&
        /(auto|scroll)/.test(getComputedStyle(e).overflowY)) { e.scrollTop = e.scrollHeight; n++; }
  }
}"""

# Give empty fields plausible values so a submit emits its (blocked, recorded)
# request body. Passwords, files and hidden fields are left alone.
_FILL_JS = """() => {
  const V = {email: 'crawler@example.com', number: '1', tel: '5550100', url: 'https://example.com',
             date: '2030-01-01', month: '2030-01', time: '09:00', 'datetime-local': '2030-01-01T09:00'};
  for (const e of document.querySelectorAll('input,textarea,select')) {
    if (e.disabled || e.readOnly || e.value) continue;
    const t = (e.type || 'text').toLowerCase();
    if (/^(password|file|hidden|checkbox|radio|submit|button|image|reset|search)$/.test(t)) continue;
    const proto = e.tagName === 'SELECT' ? HTMLSelectElement : e.tagName === 'TEXTAREA' ?
      HTMLTextAreaElement : HTMLInputElement;
    let v = V[t] || 'test';
    if (e.tagName === 'SELECT') { const o = [...e.options].find(o => o.value); if (!o) continue; v = o.value; }
    Object.getOwnPropertyDescriptor(proto.prototype, 'value').set.call(e, v);
    e.dispatchEvent(new Event('input', {bubbles: true}));
    e.dispatchEvent(new Event('change', {bubbles: true}));
  }
}"""

_SEARCH_SEL = ("input[type=search], input[role=searchbox], input[name*=search i], "
               "input[placeholder*=search i]")


# -- pure policy / helpers (unit-tested without a browser) ------------------- #
def request_policy(method: str, url: str, in_origin: Callable[[str], bool],
                   allowed: Callable[[str, str], tuple[bool, str]],
                   allow_writes: bool, is_read: bool = False) -> str:
    """Decide what to do with one browser request: 'auth' (continue with the
    role's credentials), 'plain' (continue without credentials) or 'block'.

    `is_read` marks a non-GET request known not to change state."""
    method = method.upper()
    if not in_origin(url):
        return "plain" if method in SAFE_METHODS else "block"
    ok, _ = allowed(method, url)
    if not ok:
        return "block"
    if method not in SAFE_METHODS and not allow_writes and not is_read:
        return "block"
    return "auth"


def is_graphql_query(body: Optional[str]) -> bool:
    """True only if every operation in a GraphQL POST body is visibly a query.
    Persisted queries (no document text) are opaque, so they count as writes."""
    try:
        data = json.loads(body or "")
    except Exception:
        return False
    ops = data if isinstance(data, list) else [data]
    if not ops:
        return False
    for op in ops:
        doc = op.get("query") if isinstance(op, dict) else None
        if not isinstance(doc, str) or not doc.strip():
            return False
        # over-strict on purpose: a field merely NAMED "mutation" is also refused
        if re.search(r"\b(mutation|subscription)\b", doc, re.I):
            return False
    return True


def normalize_page_url(url: str) -> str:
    """Drop in-page anchors, keep hash ROUTES (#/x, #!/x), which are real pages."""
    base, _, frag = url.partition("#")
    return f"{base}#{frag}" if frag.startswith(("/", "!/")) else base


def page_template(url: str) -> str:
    """Collapse a page URL so /things/1 and /things/2 share one budget."""
    p = urlparse(url)

    def segs(path: str) -> str:
        return "/".join("{}" if s and classify(s) else s for s in path.split("/"))
    query = "&".join(sorted(kv.split("=", 1)[0] for kv in p.query.split("&") if kv))
    return f"{p.netloc}{segs(p.path)}?{query}#{segs(p.fragment)}"


def click_denied(label: str) -> bool:
    return bool(CLICK_DENY_RE.search(label or ""))


def rank_candidates(cands: list[dict], done: set[str], groups: dict[str, int],
                    per_group: int = 2) -> list[dict]:
    """Order clickable candidates, dropping denied/already-clicked ones and
    sampling only `per_group` members of a set of look-alike (non-control) rows."""
    out = []
    for c in cands:
        if c["key"] in done or click_denied(c["label"]):
            continue
        if not c["control"] and groups.get(c["group"], 0) >= per_group:
            continue
        score = 0
        if c.get("role") == "tab":
            score -= 3
        if not c["control"]:
            score -= 2                   # rows/cards: where per-object reads hide
        if CLICK_PREFER_RE.search(c["label"]):
            score -= 1
        out.append((score, c))
    out.sort(key=lambda t: t[0])
    return [c for _, c in out]


def collect_ids(body: str, into: dict[str, list[str]], resource: str, cap: int = 3) -> None:
    """Remember a few object ids per resource name, to fill /resource/:id routes."""
    try:
        data = json.loads(body)
    except Exception:
        return
    stack, steps = [data], 0
    while stack and steps < 500:
        steps += 1
        node = stack.pop(0)
        if isinstance(node, list):
            stack.extend(node[:10])
        elif isinstance(node, dict):
            for k in ("id", "_id", "uuid", "slug"):
                v = node.get(k)
                if isinstance(v, (str, int)) and not isinstance(v, bool) and classify(str(v)):
                    ids = into.setdefault(resource, [])
                    if str(v) not in ids and len(ids) < cap:
                        ids.append(str(v))
                    break
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))


def fill_route(route: str, ids: dict[str, list[str]]) -> Optional[str]:
    """Turn /things/:id into /things/<known id>. None if an id isn't known."""
    out: list[str] = []
    last_static = ""
    for seg in route.split("/"):
        if ROUTE_PARAM_RE.match(seg):
            known = ids.get(last_static.lower())
            if not known:
                return None
            out.append(known[0])
        elif "*" in seg or ":" in seg:
            return None
        else:
            if seg:
                last_static = seg
            out.append(seg)
    return "/".join(out)


def resource_of(url: str) -> str:
    """Last non-id path segment: /api/things/12 -> things."""
    segs = [s for s in urlparse(url).path.split("/") if s and not classify(s)]
    return segs[-1].lower() if segs else ""


# -- the crawl --------------------------------------------------------------- #
async def crawl(base_url: str, auth_headers: dict[str, str],
                cookies: list[dict[str, Any]], in_origin: Callable[[str], bool],
                allowed: Callable[[str, str], tuple[bool, str]],
                seed_paths: list[str], max_pages: int = 40,
                allow_writes: bool = False, *,
                start_urls: Optional[list[str]] = None,
                max_seconds: float = 180.0, clicks_per_page: int = 20,
                limiter: Any = None,
                is_read: Optional[Callable[[str, str, Optional[str]], bool]] = None,
                fulfill: Optional[dict[str, Any]] = None,
                stats: Optional[dict[str, Any]] = None) -> list[dict[str, Any]]:
    """Return captured requests: {method,url,body,status,resp_body,content_type,blocked}.

    `fulfill` maps a URL to JSON answered locally instead of being sent — used to
    hand the page its current access token without spending a single-use refresh
    token. `stats` (if given) is filled with what the crawl covered and cut short.
    """
    st = stats if stats is not None else {}
    st.update(pages=0, clicks=0, routes_found=0, truncated=None, errors=0,
              skipped_origins={})
    if not HAVE_PLAYWRIGHT:
        st["truncated"] = "playwright not installed"
        return []
    captured: list[dict[str, Any]] = []
    blocked_seen: set[tuple] = set()
    ids: dict[str, list[str]] = {}
    js_routes: set[str] = set()
    inflight: set[Any] = set()
    repeats: dict[str, int] = {}
    last_activity = [time.monotonic()]
    deadline = time.monotonic() + max_seconds
    fulfill = {u.split("?", 1)[0]: v for u, v in (fulfill or {}).items()}

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        try:
            # downloads are refused; service workers would bypass context.route
            context = await browser.new_context(
                ignore_https_errors=True, accept_downloads=False,
                service_workers="block")
            await _seat_cookies(context, cookies, base_url)
            await context.add_init_script(_INIT_JS)

            async def on_route(route, request):
                try:
                    await _route(route, request)
                except Exception:
                    # fail closed: a request we could not judge is never sent
                    try:
                        await route.abort()
                    except Exception:
                        pass

            async def _route(route, request):
                method, url = request.method.upper(), request.url
                if url.startswith(("data:", "blob:", "about:")):
                    await route.continue_()
                    return
                canned = fulfill.get(url.split("?", 1)[0])
                if canned is not None:
                    origin = request.headers.get("origin")
                    cors = {"Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Credentials": "true",
                            "Access-Control-Allow-Headers":
                                request.headers.get("access-control-request-headers",
                                                    "content-type"),
                            "Access-Control-Allow-Methods":
                                "GET,POST,PUT,PATCH,DELETE"} if origin else {}
                    await route.fulfill(status=204 if method == "OPTIONS" else 200,
                                        headers=cors, json=canned)
                    return
                read = bool(is_read and method not in SAFE_METHODS
                            and is_read(method, url, request.post_data))
                decision = request_policy(method, url, in_origin, allowed,
                                          allow_writes, read)
                if decision == "block":
                    if in_origin(url) and method not in SAFE_METHODS:
                        sig = (method, url, request.post_data)
                        if sig not in blocked_seen:
                            blocked_seen.add(sig)
                            captured.append({
                                "method": method, "url": url,
                                "body": request.post_data, "status": None, "resp_body": "",
                                "content_type": "", "resource_type": request.resource_type,
                                "blocked": True,
                            })
                    await route.abort()
                    return
                if decision == "plain":
                    if request.resource_type in ("xhr", "fetch"):
                        o = urlparse(url)
                        host = f"{o.scheme}://{o.netloc}"
                        st["skipped_origins"][host] = st["skipped_origins"].get(host, 0) + 1
                    await route.continue_()
                    return
                headers = {**request.headers, **auth_headers}
                if limiter is not None:
                    async with limiter:
                        pass                       # pace request starts
                # One hop at a time: continue_() would let the network stack follow
                # redirects without re-entering this gate, taking the auth headers
                # (and the request) to wherever the server points.
                if request.resource_type == "eventsource":
                    await route.abort()            # endless stream: nothing to fetch
                    return
                nav = request.is_navigation_request()
                if not nav and "origin" not in headers:
                    page_o = urlparse(request.frame.url)
                    if page_o.netloc and page_o.netloc != urlparse(url).netloc:
                        headers["origin"] = f"{page_o.scheme}://{page_o.netloc}"
                resp = await route.fetch(headers=headers, max_redirects=0, timeout=15000)
                hop, hop_method = url, method
                for _ in range(5):
                    loc = resp.headers.get("location")
                    if not (300 <= resp.status < 400 and loc):
                        break
                    dest = urljoin(hop, loc)
                    captured.append({
                        "method": hop_method, "url": hop, "body": request.post_data,
                        "status": resp.status, "resp_body": "",
                        "content_type": resp.headers.get("content-type", ""),
                        "resource_type": request.resource_type, "blocked": False})
                    if nav:
                        enqueue(dest)              # visited as its own gated page
                        await route.abort()
                        return
                    if hop_method not in SAFE_METHODS:
                        if resp.status in (307, 308):
                            await route.abort()    # would re-send the body elsewhere
                            return
                        hop_method = "GET"
                    if request_policy(hop_method, dest, in_origin, allowed, False) != "auth":
                        await route.abort()
                        return
                    if limiter is not None:
                        async with limiter:
                            pass
                    hop = dest
                    resp = await route.fetch(url=dest, method=hop_method, headers=headers,
                                             max_redirects=0, timeout=15000)
                await route.fulfill(response=resp)

            await context.route("**/*", on_route)
            # accept the socket locally and never connect it to the server
            await context.route_web_socket("**/*", lambda ws: None)

            async def on_response(resp):
                try:
                    req = resp.request
                    url = req.url
                    if not in_origin(url) or url.split("?", 1)[0] in fulfill:
                        return
                    ctype = resp.headers.get("content-type", "")
                    if req.resource_type == "script" or "javascript" in ctype:
                        text = await resp.text()
                        if len(text) <= MAX_JS_BYTES:
                            js_routes.update(static_js.extract_routes(text))
                        return                  # an asset, not an API endpoint
                    if req.resource_type in ("image", "font", "media", "stylesheet"):
                        return
                    body = ""
                    if any(t in ctype for t in ("json", "text", "xml")):
                        try:
                            body = await resp.text()
                        except Exception:
                            body = ""
                    if "json" in ctype and 200 <= resp.status < 300:
                        collect_ids(body, ids, resource_of(url))
                    captured.append({
                        "method": req.method, "url": url,
                        "body": req.post_data, "status": resp.status,
                        "resp_body": body, "content_type": ctype,
                        "resource_type": req.resource_type, "blocked": False,
                    })
                except Exception:
                    pass

            def track(req):
                # long-lived streams never finish; they must not hold up settling
                if req.resource_type in ("eventsource", "websocket", "ping"):
                    return
                # background polling recurs forever: after a few repeats it is not
                # a sign that the page is still loading
                k = f"{req.method} {req.url}"
                repeats[k] = repeats.get(k, 0) + 1
                if repeats[k] > 4:
                    return
                inflight.add(req)
                last_activity[0] = time.monotonic()

            def untrack(req):
                if req in inflight:
                    inflight.discard(req)
                    last_activity[0] = time.monotonic()

            pending: list[asyncio.Task] = []
            context.on("request", track)
            context.on("requestfinished", untrack)
            context.on("requestfailed", untrack)
            context.on("response",
                       lambda r: pending.append(asyncio.ensure_future(on_response(r))))

            async def settle(cap: float = 5.0, quiet: float = 0.4) -> None:
                """Wait for network quiet, bounded (polling apps never go idle)."""
                end = min(time.monotonic() + cap, deadline)
                await asyncio.sleep(0.1)
                while time.monotonic() < end:
                    if not inflight and time.monotonic() - last_activity[0] >= quiet:
                        break
                    await asyncio.sleep(0.05)
                inflight.clear()       # whatever is left is a stream/long-poll

            queue: list[str] = []
            low: list[str] = []        # guessed routes: after everything observed
            visited: set[str] = set()
            queued: set[str] = set()
            per_tmpl: dict[str, int] = {}

            def enqueue(url: str, guess: bool = False) -> None:
                url = normalize_page_url(url)
                if url in queued or not in_origin(url) or not allowed("GET", url)[0]:
                    return
                queued.add(url)
                (low if guess else queue).append(url)
                st["routes_found"] += 1

            starts = list(start_urls or []) or [base_url]
            for u in starts + [urljoin(base_url, p) for p in seed_paths]:
                enqueue(u)

            page = await context.new_page()
            popups: list[Any] = []
            context.on("page", lambda p: popups.append(p) if p is not page else None)

            async def drain_popups() -> None:
                while popups:
                    p = popups.pop()
                    try:
                        enqueue(p.url)
                        await p.close()
                    except Exception:
                        pass

            async def collect_links() -> None:
                try:
                    for h in await page.evaluate(_LINKS_JS):
                        enqueue(h)
                except Exception:
                    pass

            async def open_page(url: str) -> bool:
                try:
                    # not "networkidle": polling/streaming pages never reach it
                    await page.goto(url, wait_until="domcontentloaded", timeout=15000)
                except Exception as e:
                    # a slow page may still be usable; a failed or redirected
                    # navigation leaves the PREVIOUS page loaded — don't explore that
                    if "Timeout" not in type(e).__name__:
                        return False
                await settle()
                return True

            def out_of_time() -> bool:
                return time.monotonic() >= deadline

            async def scroll() -> None:
                for _ in range(3):
                    before = len(captured)
                    try:
                        await page.evaluate(_SCROLL_JS)
                    except Exception:
                        return
                    await settle(cap=2.0, quiet=0.3)
                    if len(captured) == before or out_of_time():
                        return

            async def search() -> None:
                try:
                    box = page.locator(_SEARCH_SEL).first
                    if await box.count() and await box.is_visible():
                        await box.fill("a", timeout=1000)
                        await box.press("Enter", timeout=1000)
                        await settle(cap=2.5)
                except Exception:
                    pass

            app_clicks: dict[str, int] = {}   # app-wide, so shared chrome isn't re-clicked

            async def interact(url: str) -> None:
                clicks = 0
                page_groups: dict[str, int] = {}
                page_done: set[str] = set()
                while clicks < clicks_per_page and not out_of_time():
                    try:
                        cands = await page.evaluate(_CANDIDATES_JS)
                    except Exception:
                        return
                    done = page_done | {k for k, n in app_clicks.items() if n >= 3}
                    ranked = rank_candidates(cands, done, page_groups)
                    if not ranked:
                        if cands and cands[0]["dialog"]:
                            # dialog exhausted: close it and carry on with the page
                            await page.keyboard.press("Escape")
                            await settle(cap=1.0, quiet=0.2)
                            again = await page.evaluate(_CANDIDATES_JS)
                            if again and again[0]["dialog"]:
                                if not await open_page(url):
                                    return
                                again = await page.evaluate(_CANDIDATES_JS)
                            if rank_candidates(again, done, page_groups):
                                continue
                        return
                    c = ranked[0]
                    page_done.add(c["key"])
                    app_clicks[c["key"]] = app_clicks.get(c["key"], 0) + 1
                    page_groups[c["group"]] = page_groups.get(c["group"], 0) + 1
                    clicks += 1
                    st["clicks"] += 1
                    try:
                        await page.evaluate(_FILL_JS)
                        await page.locator(f'[data-bacscan-id="{c["id"]}"]').first.click(
                            timeout=1500, no_wait_after=True)
                    except Exception:
                        continue
                    await settle(cap=3.0, quiet=0.3)
                    await drain_popups()
                    await collect_links()
                    if normalize_page_url(page.url) != normalize_page_url(url):
                        enqueue(page.url)          # visited in its own right later
                        if not await open_page(url):
                            return

            while not out_of_time() and st["pages"] < max_pages:
                if not queue and not low:
                    # new guesses only once observed links are exhausted
                    for r in sorted(js_routes):
                        path = fill_route(r, ids)
                        if path:
                            for s in starts:
                                if in_origin(s):
                                    enqueue(urljoin(s, "/" + path.lstrip("/")), guess=True)
                    if not low:
                        break
                url = queue.pop(0) if queue else low.pop(0)
                tmpl = page_template(url)
                if url in visited or per_tmpl.get(tmpl, 0) >= PAGES_PER_TEMPLATE:
                    continue
                visited.add(url)
                per_tmpl[tmpl] = per_tmpl.get(tmpl, 0) + 1
                st["pages"] += 1
                if not await open_page(url):
                    st["errors"] += 1
                    continue
                await collect_links()
                await scroll()
                await search()
                await interact(url)
                await collect_links()
                await drain_popups()

            left = len([u for u in queue + low if u not in visited
                        and per_tmpl.get(page_template(u), 0) < PAGES_PER_TEMPLATE])
            if left:
                why = "time" if out_of_time() else "page"
                st["truncated"] = f"{why} budget reached with {left} page(s) unvisited"
            if pending:
                await asyncio.wait(pending, timeout=5)
            await context.close()
        finally:
            await browser.close()
    return captured


async def _seat_cookies(context, cookies: list[dict[str, Any]], base_url: str) -> None:
    fixed = []
    for c in cookies or []:
        c = dict(c)
        # add_cookies needs a domain or url; a domain-less cookie is bound
        # to the target origin (never sent anywhere else)
        dom = (c.get("domain") or "").removesuffix(".local")
        if dom:
            c["domain"] = dom
        else:
            c.pop("domain", None)
            c.pop("path", None)
            c["url"] = base_url
        fixed.append(c)
    if fixed:
        try:
            await context.add_cookies(fixed)
        except Exception:
            pass
