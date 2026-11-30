import os
import re
import shutil
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

import httpx

from bearscan.web.snapshot import (
    MAX_BODY_CHARS,
    USER_AGENT,
    CrawlResult,
    Snapshot,
    from_httpx,
    normalize,
    same_origin,
)

if TYPE_CHECKING:
    from playwright.sync_api import Browser, Playwright, Response

CHROMIUM_ENV = "BEARSCAN_CHROMIUM"
SYSTEM_BROWSERS = ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable")
NAVIGATION_TIMEOUT_MS = 20_000
LINK = re.compile(r"""href\s*=\s*["']([^"'#\s]+)""", re.IGNORECASE)
STATIC_SUFFIXES = (
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
)
CAPTURED_TYPES = {"document": "document", "xhr": "api", "fetch": "api"}
NO_BROWSER_NOTE = (
    "Playwright is not installed, so pages were read as plain HTML and JavaScript routes and API calls were "
    "not mapped. Run `bearscan setup` to add browser support."
)


def crawl(target: str, max_pages: int, client: httpx.Client) -> CrawlResult:
    rendered = crawl_with_browser(target, max_pages)
    if isinstance(rendered, CrawlResult):
        return rendered
    html = crawl_html(target, max_pages, client)
    return CrawlResult(html.pages, html.apis, html.mode, (rendered,))


def crawl_with_browser(target: str, max_pages: int) -> CrawlResult | str:
    try:
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright
    except ImportError:
        return NO_BROWSER_NOTE
    try:
        playwright = sync_playwright().start()
    except Exception as exc:
        # Why: Playwright raises a bare Exception when its Node driver cannot start (a missing library).
        return (
            f"The Playwright driver could not start ({_first_line(exc)}), so pages were read as plain HTML."
        )
    try:
        browser = _launch(playwright)
    except PlaywrightError as exc:
        playwright.stop()
        return f"Chromium could not start ({_first_line(exc)}), so pages were read as plain HTML."
    try:
        return _browse(browser, target, max_pages)
    finally:
        browser.close()
        playwright.stop()


def _browse(browser: "Browser", target: str, max_pages: int) -> CrawlResult:
    from playwright.sync_api import Error as PlaywrightError

    pages: list[Snapshot] = []
    apis: list[Snapshot] = []
    notes: list[str] = []
    page = browser.new_context(ignore_https_errors=True, user_agent=USER_AGENT).new_page()
    captured: list[Response] = []
    page.on("response", lambda response: captured.append(response))
    queue, seen = [normalize(target)], set[str]()
    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        captured.clear()
        try:
            page.goto(url, wait_until="networkidle", timeout=NAVIGATION_TIMEOUT_MS)
        except PlaywrightError:
            notes.append(f"Could not load {url} in the browser.")
            continue
        for snapshot in (_snapshot(response, target) for response in list(captured)):
            if snapshot is not None:
                (pages if snapshot.kind == "document" else apis).append(snapshot)
        links = page.eval_on_selector_all("a[href]", "elements => elements.map(e => e.href)")
        queue.extend(
            normalize(link) for link in links if same_origin(link, target) and normalize(link) not in seen
        )
    return CrawlResult(tuple(pages), tuple(apis), "browser", tuple(notes))


def _first_line(exc: BaseException) -> str:
    return (str(exc).splitlines() or [type(exc).__name__])[0]


def crawl_html(target: str, max_pages: int, client: httpx.Client) -> CrawlResult:
    pages: list[Snapshot] = []
    queue, seen = [normalize(target)], set[str]()
    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            snapshot = from_httpx(client.get(url))
        except httpx.HTTPError:
            continue
        pages.append(snapshot)
        if "html" in snapshot.content_type:
            for href in LINK.findall(snapshot.body):
                link = normalize(urljoin(snapshot.url, href))
                path = urlsplit(link).path.lower()
                if same_origin(link, target) and link not in seen and not path.endswith(STATIC_SUFFIXES):
                    queue.append(link)
    return CrawlResult(tuple(pages), (), "html")


def _launch(playwright: "Playwright") -> "Browser":
    from playwright.sync_api import Error as PlaywrightError

    executable = os.environ.get(CHROMIUM_ENV)
    if executable:
        return playwright.chromium.launch(executable_path=executable)
    try:
        return playwright.chromium.launch()
    except PlaywrightError:
        # Why: without Playwright's own browser download, a system Chromium (Kali's apt package) works too.
        system = next((path for name in SYSTEM_BROWSERS if (path := shutil.which(name))), None)
        if system is None:
            raise
        return playwright.chromium.launch(executable_path=system)


def _snapshot(response: "Response", target: str) -> Snapshot | None:
    from playwright.sync_api import Error as PlaywrightError

    kind = CAPTURED_TYPES.get(response.request.resource_type)
    if kind is None or not same_origin(response.url, target):
        return None
    pairs = response.headers_array()
    headers = {pair["name"].lower(): pair["value"] for pair in pairs if pair["name"].lower() != "set-cookie"}
    cookies = tuple(pair["value"] for pair in pairs if pair["name"].lower() == "set-cookie")
    try:
        body = response.text()[:MAX_BODY_CHARS]
    except PlaywrightError:
        body = ""
    return Snapshot(response.url, response.status, headers, cookies, body, kind)
