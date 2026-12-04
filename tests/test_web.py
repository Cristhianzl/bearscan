import importlib.util
import json
import socket
import sys
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest
from support import AWS_KEY

from bearscan.checks.rules import load_rules
from bearscan.core.severity import Severity
from bearscan.web.checks import run_web_checks
from bearscan.web.crawl import crawl_html
from bearscan.web.exposure import exposure_issues
from bearscan.web.headers import PROBE_ORIGIN, cookie_issues, cors_issue, header_issues
from bearscan.web.snapshot import Snapshot, http_client

sys.path.insert(0, str(Path(__file__).parent / "e2e"))
from fixture_site import FixtureHandler

SECURE_HEADERS = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


def page(
    url: str = "https://app.example.com/", headers: dict[str, str] | None = None, **extra: object
) -> Snapshot:
    return Snapshot(url=url, status=200, headers=headers if headers is not None else {}, **extra)  # type: ignore[arg-type]


def test_should_report_every_missing_header_when_page_sends_none() -> None:
    checks = {issue.check for issue in header_issues(page())}

    assert checks == {
        "missing-csp",
        "missing-hsts",
        "missing-nosniff",
        "missing-frame-protection",
        "missing-referrer-policy",
    }


def test_should_accept_secure_headers_and_skip_hsts_over_http() -> None:
    assert list(header_issues(page(headers=SECURE_HEADERS))) == []
    assert "missing-hsts" not in {i.check for i in header_issues(page("http://app.example.com/"))}


def test_should_flag_cookie_attributes_once_per_cookie() -> None:
    snapshots = [page(set_cookies=("session=abc; Path=/",)), page(set_cookies=("session=def; Path=/",))]

    checks = sorted(issue.check for issue in cookie_issues(snapshots))

    assert checks == [
        "cookie-no-samesite-session",
        "cookie-not-httponly-session",
        "cookie-not-secure-session",
    ]


def test_should_accept_cookie_with_secure_httponly_and_samesite() -> None:
    hardened = page(set_cookies=("session=abc; Path=/; Secure; HttpOnly; SameSite=Lax",))

    assert list(cookie_issues([hardened])) == []


def test_should_flag_reflected_origin_with_credentials_as_high() -> None:
    probe = page(
        headers={"access-control-allow-origin": PROBE_ORIGIN, "access-control-allow-credentials": "true"}
    )

    issue = cors_issue(probe)

    assert issue is not None
    assert (issue.severity, issue.owasp) == (Severity.HIGH, "A01:2025")


def test_should_ignore_public_wildcard_cors_without_credentials() -> None:
    assert cors_issue(page(headers={"access-control-allow-origin": "*"})) is None


def test_should_report_sensitive_fields_and_masked_secrets_in_json() -> None:
    body = json.dumps([{"email": "a@example.com", "password_hash": "x" * 20, "nested": {"api_key": AWS_KEY}}])
    response = page(headers={"content-type": "application/json"}, body=body, kind="api")

    issues = list(exposure_issues(response, load_rules()))

    fields = next(i for i in issues if i.check == "sensitive-fields")
    secret = next(i for i in issues if i.check.startswith("secret-"))
    assert "api_key, password_hash" in fields.title
    assert fields.standards == ("API3:2023",)
    assert AWS_KEY not in secret.detail


def test_should_ignore_empty_sensitive_fields_and_non_json_bodies() -> None:
    empty = page(headers={"content-type": "application/json"}, body=json.dumps({"password": ""}))

    assert list(exposure_issues(empty, load_rules())) == []
    assert list(exposure_issues(page(body="password=1"), load_rules())) == []


def test_should_follow_same_origin_links_and_skip_assets_when_crawling_html() -> None:
    pages = {
        "/": '<a href="/about">a</a><a href="https://other.example/x">x</a>'
        '<link href="/app.css"><a href="#top">t</a>',
        "/about": "<a href='/'>home</a>",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=pages.get(request.url.path, ""), headers={"content-type": "text/html"}
        )

    with http_client(verify=True, transport=httpx.MockTransport(handler)) as client:
        result = crawl_html("https://app.example.com/", 10, client)

    assert [snapshot.url for snapshot in result.pages] == [
        "https://app.example.com/",
        "https://app.example.com/about",
    ]


@pytest.fixture
def fixture_site() -> Iterator[str]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = ThreadingHTTPServer(("127.0.0.1", port), FixtureHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}/"
    server.shutdown()


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None, reason="Playwright is not installed")
def test_should_map_javascript_api_calls_and_find_exposure_when_browser_is_available(
    fixture_site: str,
) -> None:
    report = run_web_checks(fixture_site, lambda _: None)

    rules = {finding.rule_id for finding in report.findings}
    assert report.browser.state == "ran"
    assert {"web.sensitive-fields", "web.cors-reflected-origin", "web.missing-csp"} <= rules
    assert any(rule.startswith("web.secret-") for rule in rules)
    assert AWS_KEY not in json.dumps([finding.model_dump() for finding in report.findings])


def test_should_list_the_pages_it_mapped_when_the_site_loads(
    fixture_site: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bearscan.web.crawl.crawl_with_browser", lambda *_: "no browser")

    report = run_web_checks(fixture_site, lambda _: None)

    assert report.pages
    assert all(page.startswith(fixture_site) for page in report.pages)


class FakeChromium:
    def __init__(self) -> None:
        self.paths: list[str | None] = []

    def launch(self, executable_path: str | None = None) -> str:
        from playwright.sync_api import Error as PlaywrightError

        self.paths.append(executable_path)
        if executable_path is None:
            raise PlaywrightError("Executable doesn't exist")
        return f"browser:{executable_path}"


class FakePlaywright:
    def __init__(self) -> None:
        self.chromium = FakeChromium()


def test_should_fall_back_to_system_chromium_when_playwright_has_no_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("playwright")
    from bearscan.web import crawl

    playwright = FakePlaywright()
    monkeypatch.delenv(crawl.CHROMIUM_ENV, raising=False)
    monkeypatch.setattr(
        crawl.shutil, "which", lambda name: "/usr/bin/chromium" if name == "chromium" else None
    )

    browser = crawl._launch(playwright)  # type: ignore[arg-type]

    assert browser == "browser:/usr/bin/chromium"
    assert playwright.chromium.paths == [None, "/usr/bin/chromium"]


def test_should_fall_back_to_html_when_the_playwright_driver_cannot_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pytest.importorskip("playwright")
    from bearscan.web import crawl

    class BrokenDriver:
        def start(self) -> None:
            raise Exception("Connection closed while reading from the driver")

    monkeypatch.setattr("playwright.sync_api.sync_playwright", lambda: BrokenDriver())

    result = crawl.crawl_with_browser("http://127.0.0.1:9/", 1)

    assert result == (
        "The Playwright driver could not start (Connection closed while reading from the driver), "
        "so pages were read as plain HTML."
    )
