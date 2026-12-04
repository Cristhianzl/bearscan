from contextlib import suppress
from typing import TYPE_CHECKING

from bearscan.auth.models import Identity
from bearscan.web.snapshot import same_origin

if TYPE_CHECKING:
    from playwright.sync_api import Page, Request

LOGIN_TIMEOUT_MS = 300_000
SETTLE_TIMEOUT_MS = 10_000


def capture_identity(
    page: "Page", label: str, target: str, logged_in_url: str, timeout_ms: int = LOGIN_TIMEOUT_MS
) -> Identity:
    """Wait while the operator logs in by hand in a visible browser, then keep only the session."""
    from playwright.sync_api import TimeoutError as PlaywrightTimeout

    authorization: list[str] = []

    def remember(request: "Request") -> None:
        value = request.headers.get("authorization")
        if value and same_origin(request.url, target):
            authorization.append(value)

    page.on("request", remember)
    page.goto(target, wait_until="domcontentloaded")
    page.wait_for_url(logged_in_url, timeout=timeout_ms)
    # Why: single-page apps send their token on the first API calls after login; some never go idle.
    with suppress(PlaywrightTimeout):
        page.wait_for_load_state("networkidle", timeout=SETTLE_TIMEOUT_MS)
    headers: list[tuple[str, str]] = []
    cookies = "; ".join(f"{cookie['name']}={cookie['value']}" for cookie in page.context.cookies(target))
    if cookies:
        headers.append(("Cookie", cookies))
    if authorization:
        headers.append(("Authorization", authorization[-1]))
    return Identity(label, tuple(headers))
