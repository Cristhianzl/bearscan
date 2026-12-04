from collections.abc import Callable
from dataclasses import dataclass, replace

import httpx

from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.checks.rules import load_rules
from bearscan.core.models import Finding
from bearscan.core.run import ToolStatus
from bearscan.web.crawl import crawl
from bearscan.web.exposure import exposure_issues
from bearscan.web.headers import PROBE_ORIGIN, cookie_issues, cors_issue, header_issues
from bearscan.web.snapshot import CrawlResult, from_httpx, http_client

MAX_PAGES = 15
MAX_CORS_PROBES = 3
UNTRUSTED_CERT_NOTE = (
    "The certificate is not trusted, so the built-in checks read the site without verifying it."
)


@dataclass(frozen=True)
class WebReport:
    findings: tuple[Finding, ...]
    notes: tuple[str, ...]
    browser: ToolStatus
    pages: tuple[str, ...] = ()


def run_web_checks(
    target: str, stage: Callable[[str], None], transport: httpx.BaseTransport | None = None
) -> WebReport:
    stage("Mapping pages and API calls")
    client, notes = _client(target, transport)
    try:
        result = crawl(target, MAX_PAGES, client)
        if not result.pages:
            note = f"Could not load {target}; the built-in web checks did not run."
            return WebReport((), (*notes, *result.notes, note), _browser_status(result))
        issues = _issues(result, client, stage)
    finally:
        client.close()
    findings = tuple(build_url_finding(location, issue) for location, issue in issues)
    summary = f"Mapped {len(result.pages)} pages and {len(result.apis)} API calls ({result.mode} crawl)."
    pages = tuple(snapshot.url for snapshot in (*result.pages, *result.apis))
    return WebReport(findings, (*notes, *result.notes, summary), _browser_status(result), pages)


def _issues(
    result: CrawlResult, client: httpx.Client, stage: Callable[[str], None]
) -> list[tuple[str, UrlIssue]]:
    main = result.pages[0]
    issues = [(main.url, issue) for issue in header_issues(main)]
    issues += [(main.url, issue) for issue in cookie_issues((*result.pages, *result.apis))]
    stage("Checking CORS")
    probe_urls = list(dict.fromkeys([main.url, *(api.url for api in result.apis)]))[:MAX_CORS_PROBES]
    flagged: list[UrlIssue] = []
    for url in probe_urls:
        try:
            issue = cors_issue(from_httpx(client.get(url, headers={"Origin": PROBE_ORIGIN})))
        except httpx.HTTPError:
            continue
        if issue is not None:
            flagged.append(issue)
    if flagged:
        # Why: one CORS policy usually covers the whole site, so it is reported once for all of it.
        worst = min(flagged, key=lambda issue: issue.severity.rank)
        detail = f"{worst.detail.rsplit(' on ', 1)[0]} on {len(flagged)} of {len(probe_urls)} probed URLs"
        issues.append((main.url, replace(worst, detail=detail)))
    stage("Looking for sensitive data in API responses")
    rules = load_rules()
    for response in (*result.apis, *(page for page in result.pages if page.is_json)):
        issues += [(response.url, issue) for issue in exposure_issues(response, rules)]
    return issues


def _client(target: str, transport: httpx.BaseTransport | None) -> tuple[httpx.Client, tuple[str, ...]]:
    client = http_client(verify=True, transport=transport)
    try:
        client.head(target)
    except httpx.ConnectError as exc:
        if "certificate" not in str(exc).lower():
            return client, ()
        client.close()
        # Why: staging often uses self-signed certificates; testssl.sh reports the certificate itself.
        return http_client(verify=False, transport=transport), (UNTRUSTED_CERT_NOTE,)
    except httpx.HTTPError:
        pass
    return client, ()


def _browser_status(result: CrawlResult) -> ToolStatus:
    if result.mode == "browser":
        return ToolStatus(name="playwright", state="ran", findings=len(result.apis))
    detail = result.notes[0] if result.notes else "not installed"
    return ToolStatus(name="playwright", state="missing", detail=detail)
