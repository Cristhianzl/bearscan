from collections.abc import Iterable, Iterator

from bearscan.adapters.web import UrlIssue
from bearscan.core.severity import Severity
from bearscan.web.snapshot import Snapshot

TOOL = "web"
PROBE_ORIGIN = "https://bearscan-cors-probe.invalid"
HEADER_FIX = "Send this header from the web server, reverse proxy, or framework middleware on every response."
COOKIE_FIX = (
    "Set the cookie with Secure, HttpOnly, and SameSite=Lax (or Strict) unless JavaScript must read it."
)
CORS_FIX = (
    "Allow only an explicit list of trusted origins, and never reflect the request's Origin with credentials."
)
COOKIE_CHECKS = (
    ("cookie-not-secure", "secure", "without Secure", "CWE-614", Severity.MEDIUM),
    ("cookie-not-httponly", "httponly", "without HttpOnly", "CWE-1004", Severity.MEDIUM),
    ("cookie-no-samesite", "samesite", "without SameSite", "CWE-1275", Severity.LOW),
)


def header_issues(page: Snapshot) -> Iterator[UrlIssue]:
    headers = page.headers
    csp = headers.get("content-security-policy", "")
    if not csp:
        yield _header_issue(
            page, "missing-csp", "Content-Security-Policy header is missing", Severity.MEDIUM, "CWE-693"
        )
    if page.url.startswith("https://") and "strict-transport-security" not in headers:
        yield _header_issue(
            page, "missing-hsts", "Strict-Transport-Security header is missing", Severity.MEDIUM, "CWE-319"
        )
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        yield _header_issue(
            page, "missing-nosniff", "X-Content-Type-Options: nosniff is missing", Severity.LOW, "CWE-693"
        )
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        title = "Page can be framed (no X-Frame-Options or frame-ancestors)"
        yield _header_issue(page, "missing-frame-protection", title, Severity.MEDIUM, "CWE-1021")
    if "referrer-policy" not in headers:
        yield _header_issue(
            page, "missing-referrer-policy", "Referrer-Policy header is missing", Severity.LOW, "CWE-200"
        )


def cookie_issues(snapshots: Iterable[Snapshot]) -> Iterator[UrlIssue]:
    seen: set[tuple[str, str]] = set()
    for snapshot in snapshots:
        for raw in snapshot.set_cookies:
            name = raw.split("=", 1)[0].strip()
            attributes = {part.strip().split("=", 1)[0].lower() for part in raw.split(";")[1:]}
            for check, attribute, problem, cwe, severity in COOKIE_CHECKS:
                insecure_channel = attribute == "secure" and not snapshot.url.startswith("https://")
                if attribute in attributes or insecure_channel or (check, name) in seen:
                    continue
                seen.add((check, name))
                yield UrlIssue(
                    tool=TOOL,
                    check=f"{check}-{name}",
                    title=f"Cookie '{name}' is set {problem}",
                    severity=severity,
                    detail=f"Set-Cookie: {name}=... on {snapshot.url}",
                    remediation=COOKIE_FIX,
                    cwe=cwe,
                    owasp="A07:2025",
                )


def cors_issue(probe: Snapshot) -> UrlIssue | None:
    allowed = probe.headers.get("access-control-allow-origin", "")
    credentials = probe.headers.get("access-control-allow-credentials", "").lower() == "true"
    if allowed == PROBE_ORIGIN:
        severity = Severity.HIGH if credentials else Severity.MEDIUM
        title = "CORS reflects any Origin" + (" and allows credentials" if credentials else "")
    elif allowed == "*" and credentials:
        severity, title = Severity.MEDIUM, "CORS allows any origin together with credentials"
    else:
        return None
    return UrlIssue(
        tool=TOOL,
        check="cors-reflected-origin",
        title=title,
        severity=severity,
        detail=f"Origin {PROBE_ORIGIN} got Access-Control-Allow-Origin: {allowed} on {probe.url}",
        remediation=CORS_FIX,
        cwe="CWE-942",
        owasp="A01:2025",
    )


def _header_issue(page: Snapshot, check: str, title: str, severity: Severity, cwe: str) -> UrlIssue:
    return UrlIssue(
        tool=TOOL,
        check=check,
        title=title,
        severity=severity,
        detail=f"{page.url} (HTTP {page.status})",
        remediation=HEADER_FIX,
        cwe=cwe,
        owasp="A02:2025",
    )
