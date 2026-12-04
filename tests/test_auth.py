import importlib.util
import stat
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from bearscan.auth.middleware import OffTargetRequestError, identity_client
from bearscan.auth.models import SESSION_TTL, Identity, basic_identity, bearer_identity
from bearscan.auth.store import IdentityStore, IdentityStoreError

TARGET = "https://staging.example.com/"
TOKEN = "live-session-token"


def echo_credentials(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=request.headers.get("authorization", "none"))


def test_should_hide_credentials_when_identity_is_printed() -> None:
    assert TOKEN not in repr(bearer_identity("alice", TOKEN))


@pytest.mark.parametrize(
    ("identity", "expected"),
    [
        (bearer_identity("alice", TOKEN), f"Bearer {TOKEN}"),
        (basic_identity("alice", "user", "pass"), "Basic dXNlcjpwYXNz"),
        (Identity("anonymous"), "none"),
    ],
)
def test_should_send_the_credentials_of_the_identity(identity: Identity, expected: str) -> None:
    with identity_client(identity, TARGET, transport=httpx.MockTransport(echo_credentials)) as client:
        assert client.get(TARGET).text == expected


@pytest.mark.parametrize("url", ["https://evil.example.com/", "http://staging.example.com/"])
def test_should_refuse_to_send_a_session_outside_the_target(url: str) -> None:
    transport = httpx.MockTransport(echo_credentials)

    with (
        identity_client(bearer_identity("alice", TOKEN), TARGET, transport=transport) as client,
        pytest.raises(OffTargetRequestError),
    ):
        client.get(url)


def test_should_load_saved_identity_when_store_is_reopened(tmp_path: Path) -> None:
    path = tmp_path / "bearscan" / "identities.json"
    alice, bob = bearer_identity("alice", TOKEN), bearer_identity("bob", "other")

    IdentityStore(path).add(alice)
    IdentityStore(path).add(bob)
    IdentityStore(path).remove("bob")

    assert IdentityStore(path).load() == (alice,)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX file modes")
def test_should_keep_sessions_readable_only_by_the_user(tmp_path: Path) -> None:
    path = tmp_path / "identities.json"

    IdentityStore(path).add(bearer_identity("alice", TOKEN))

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_should_drop_identity_when_its_session_is_too_old(tmp_path: Path) -> None:
    store = IdentityStore(tmp_path / "identities.json")
    expired = datetime.now(UTC) - SESSION_TTL - timedelta(minutes=1)

    store.add(Identity("alice", (("Cookie", "sid=1"),), captured_at=expired))

    assert store.load() == ()


def test_should_not_quote_the_session_when_the_store_is_damaged(tmp_path: Path) -> None:
    path = tmp_path / "identities.json"
    path.write_text(f'[{{"label": 1, "headers": "{TOKEN}"}}]', encoding="utf-8")

    with pytest.raises(IdentityStoreError) as caught:
        IdentityStore(path).load()

    assert TOKEN not in str(caught.value)


class LoginHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        pages = {
            "/": "<script>location.href = '/login-submitted'</script>",
            "/home": f"<script>fetch('/api/me', {{headers: {{Authorization: 'Bearer {TOKEN}'}}}})</script>",
        }
        redirect = self.path == "/login-submitted"
        self.send_response(302 if redirect else 200)
        if redirect:
            self.send_header("Set-Cookie", "sid=abc123; HttpOnly; Path=/")
            self.send_header("Location", "/home")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(pages.get(self.path, "").encode("utf-8"))

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def login_site() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), LoginHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    server.server_close()


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None, reason="Playwright is not installed")
def test_should_capture_cookie_and_token_when_operator_logs_in(login_site: str) -> None:
    from playwright.sync_api import sync_playwright

    from bearscan.auth.capture import capture_identity
    from bearscan.web.crawl import _launch

    with sync_playwright() as playwright:
        browser = _launch(playwright)
        identity = capture_identity(browser.new_page(), "alice", login_site, "**/home", timeout_ms=15_000)
        browser.close()

    assert dict(identity.headers) == {"Cookie": "sid=abc123", "Authorization": f"Bearer {TOKEN}"}


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None, reason="Playwright is not installed")
def test_should_fail_instead_of_returning_an_anonymous_session_when_login_never_completes(
    login_site: str,
) -> None:
    from playwright.sync_api import TimeoutError as PlaywrightTimeout
    from playwright.sync_api import sync_playwright

    from bearscan.auth.capture import capture_identity
    from bearscan.web.crawl import _launch

    with sync_playwright() as playwright:
        browser = _launch(playwright)
        with pytest.raises(PlaywrightTimeout):
            capture_identity(browser.new_page(), "alice", login_site, "**/never", timeout_ms=500)
        browser.close()
