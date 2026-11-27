"""Headless browser crawl (Playwright) — records runtime XHR/fetch per role.

This is the primary discovery source because it both (a) finds endpoints only
built at runtime (the thing static parsing misses) and (b) captures response
*bodies*, which the harvester needs to attribute object ownership.

Per role: open a context with the role's cookies, visit seed pages, click
in-origin elements breadth-first, and intercept every network request.

Safety policy — enforced at the browser, for EVERY request the page makes
(navigations, XHR/fetch, form submits triggered by clicks):
  * the role's auth headers are attached ONLY to in-origin requests; third-party
    requests (CDNs, analytics) never see credentials;
  * in-origin requests that the scope gate denies (logout, delete-account, ...)
    are aborted;
  * state-changing requests (anything but GET/HEAD/OPTIONS) are aborted unless
    mutations are explicitly allowed. A blocked write is still RECORDED (method,
    url, body) as a discovered endpoint — we learn the surface without firing it.
"""
from __future__ import annotations

from typing import Any, Callable
from urllib.parse import urljoin

try:
    from playwright.async_api import async_playwright
    HAVE_PLAYWRIGHT = True
except Exception:  # pragma: no cover
    HAVE_PLAYWRIGHT = False


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# label hints we never click even though writes are blocked at the network layer
# (a click can still change client-side state, e.g. clear a cart in localStorage)
SAFE_CLICK_DENY = ("logout", "log out", "sign out", "signout", "delete", "remove",
                   "pay", "checkout", "buy", "confirm", "submit order")


def request_policy(method: str, url: str, in_origin: Callable[[str], bool],
                   allowed: Callable[[str, str], tuple[bool, str]],
                   allow_writes: bool) -> str:
    """Decide what to do with one browser request: 'auth' (continue with the
    role's credentials), 'plain' (continue without credentials) or 'block'."""
    method = method.upper()
    if not in_origin(url):
        return "plain"
    ok, _ = allowed(method, url)
    if not ok:
        return "block"
    if method not in SAFE_METHODS and not allow_writes:
        return "block"
    return "auth"


async def crawl(base_url: str, auth_headers: dict[str, str],
                cookies: list[dict[str, Any]], in_origin: Callable[[str], bool],
                allowed: Callable[[str, str], tuple[bool, str]],
                seed_paths: list[str], max_pages: int = 25,
                dom_wait_ms: int = 800, allow_writes: bool = False) -> list[dict[str, Any]]:
    """Return captured requests: {method,url,body,status,resp_body,content_type,blocked}."""
    if not HAVE_PLAYWRIGHT:
        return []
    captured: list[dict[str, Any]] = []

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        context = await browser.new_context(ignore_https_errors=True)
        if cookies:
            fixed = []
            for c in cookies:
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
            try:
                await context.add_cookies(fixed)
            except Exception:
                pass

        async def on_route(route, request):
            decision = request_policy(request.method, request.url, in_origin,
                                      allowed, allow_writes)
            if decision == "block":
                if in_origin(request.url) and request.method.upper() not in SAFE_METHODS:
                    captured.append({
                        "method": request.method, "url": request.url,
                        "body": request.post_data, "status": None, "resp_body": "",
                        "content_type": "", "resource_type": request.resource_type,
                        "blocked": True,
                    })
                await route.abort()
                return
            if decision == "auth" and auth_headers:
                headers = {**request.headers, **auth_headers}
                await route.continue_(headers=headers)
                return
            await route.continue_()

        await context.route("**/*", on_route)

        async def on_response(resp):
            try:
                req = resp.request
                url = req.url
                if not in_origin(url):
                    return
                if req.resource_type in ("image", "font", "media", "stylesheet"):
                    return
                ctype = resp.headers.get("content-type", "")
                body = ""
                if any(t in ctype for t in ("json", "text", "xml", "javascript")):
                    try:
                        body = await resp.text()
                    except Exception:
                        body = ""
                captured.append({
                    "method": req.method, "url": url,
                    "body": req.post_data, "status": resp.status,
                    "resp_body": body, "content_type": ctype,
                    "resource_type": req.resource_type, "blocked": False,
                })
            except Exception:
                pass

        context.on("response", on_response)
        page = await context.new_page()

        # BFS over same-origin, scope-allowed navigations
        queue = [base_url] + [urljoin(base_url, p) for p in seed_paths]
        visited: set[str] = set()
        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited or not in_origin(url) or not allowed("GET", url)[0]:
                continue
            visited.add(url)
            try:
                await page.goto(url, wait_until="networkidle", timeout=15000)
                await page.wait_for_timeout(dom_wait_ms)
            except Exception:
                continue
            try:
                hrefs = await page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)")
            except Exception:
                hrefs = []
            for h in hrefs:
                h = h.split("#", 1)[0] or h
                if (in_origin(h) and allowed("GET", h)[0]
                        and h not in visited and h not in queue):
                    queue.append(h)
            await _safe_clicks(page, base_url)

        await context.close()
        await browser.close()
    return captured


async def _safe_clicks(page, base_url: str, limit: int = 6) -> None:
    """Click a few buttons that may trigger XHR. Writes they cause are blocked at
    the network layer (see on_route); this only avoids obviously destructive UI."""
    try:
        buttons = await page.query_selector_all("button, [role=button]")
    except Exception:
        return
    clicked = 0
    for b in buttons:
        if clicked >= limit:
            break
        try:
            label = ((await b.inner_text()) or "").strip().lower()
            if any(bad in label for bad in SAFE_CLICK_DENY):
                continue
            await b.click(timeout=1500, no_wait_after=True)
            await page.wait_for_timeout(300)
            clicked += 1
            # a click may navigate away; come back so later buttons still exist
            if not page.url.startswith(base_url):
                await page.go_back(timeout=5000)
        except Exception:
            continue
