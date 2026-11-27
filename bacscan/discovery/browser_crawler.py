"""Headless browser crawl (Playwright) — records runtime XHR/fetch per role.

This is the primary discovery source because it both (a) finds endpoints only
built at runtime (the thing static parsing misses) and (b) captures response
*bodies*, which the harvester needs to attribute object ownership.

Per role: open a context with the role's auth (cookies + extra headers), visit
seed pages, click safe in-origin elements breadth-first, and intercept every
network request/response. Deny-listed and out-of-origin requests are not blocked
at the browser (we need to observe them) but are filtered by the caller.
"""
from __future__ import annotations

import asyncio
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

try:
    from playwright.async_api import async_playwright
    HAVE_PLAYWRIGHT = True
except Exception:  # pragma: no cover
    HAVE_PLAYWRIGHT = False


SAFE_CLICK_DENY = ("logout", "sign out", "signout", "delete", "remove", "pay",
                   "checkout", "buy", "confirm", "submit order")


async def crawl(base_url: str, extra_headers: dict[str, str],
                cookies: list[dict[str, Any]], in_origin: Callable[[str], bool],
                seed_paths: list[str], max_pages: int = 25,
                dom_wait_ms: int = 800) -> list[dict[str, Any]]:
    """Return captured requests: {method,url,body,status,resp_body,content_type}."""
    if not HAVE_PLAYWRIGHT:
        return []
    captured: list[dict[str, Any]] = []
    seen_urls: set[str] = set()

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True)
        context = await browser.new_context(ignore_https_errors=True)
        if extra_headers:
            await context.set_extra_http_headers(extra_headers)
        if cookies:
            try:
                await context.add_cookies(cookies)
            except Exception:
                pass
        page = await context.new_page()

        async def on_response(resp):
            try:
                req = resp.request
                url = req.url
                if req.resource_type in ("image", "font", "media", "stylesheet"):
                    return
                ctype = resp.headers.get("content-type", "")
                body = ""
                if any(t in ctype for t in ("json", "text", "xml", "javascript")):
                    try:
                        body = await resp.text()
                    except Exception:
                        body = ""
                post = req.post_data
                captured.append({
                    "method": req.method, "url": url,
                    "body": post, "status": resp.status,
                    "resp_body": body[:200000], "content_type": ctype,
                    "resource_type": req.resource_type,
                })
            except Exception:
                pass

        context.on("response", on_response)

        # BFS over same-origin navigations
        queue = [base_url] + [urljoin(base_url, p) for p in seed_paths]
        visited: set[str] = set()
        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited or not in_origin(url):
                continue
            visited.add(url)
            try:
                await page.goto(url, wait_until="networkidle", timeout=15000)
                await page.wait_for_timeout(dom_wait_ms)
            except Exception:
                continue
            # collect in-origin links
            try:
                hrefs = await page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)")
            except Exception:
                hrefs = []
            for h in hrefs:
                if in_origin(h) and h not in visited and h not in queue:
                    queue.append(h)
            # click a few safe buttons that may trigger XHR (no destructive labels)
            await _safe_clicks(page)

        await context.close()
        await browser.close()
    return captured


async def _safe_clicks(page, limit: int = 6) -> None:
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
        except Exception:
            continue
