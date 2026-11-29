from dataclasses import dataclass
from urllib.parse import urlsplit

from bearscan.adapters.base import rule_id
from bearscan.adapters.errors import ToolSkippedError
from bearscan.adapters.standards import WEB_CONFIGURATION_STANDARDS
from bearscan.core.fingerprint import compute_fingerprint
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.redaction import clip_text
from bearscan.core.severity import Severity

WEB_SCHEMES = frozenset({"http", "https"})
DEFAULT_TLS_PORT = 443
MAX_SNIPPET_CHARS = 240
MAX_TITLE_CHARS = 120


@dataclass(frozen=True)
class UrlIssue:
    tool: str
    check: str
    title: str
    severity: Severity
    detail: str
    remediation: str
    cwe: str = "CWE-326"
    owasp: str = "A04:2025"
    standards: tuple[str, ...] = WEB_CONFIGURATION_STANDARDS


def validate_target_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if parts.scheme not in WEB_SCHEMES or not parts.hostname:
        raise ValueError("--url must be an http:// or https:// address with a host name.")
    if parts.username or parts.password:
        raise ValueError("--url must not embed credentials; they would end up in tool logs and saved runs.")
    return parts.geturl()


def tls_endpoint(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ToolSkippedError("target is not HTTPS")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{host}:{parts.port or DEFAULT_TLS_PORT}"


def build_url_finding(target: str, issue: UrlIssue) -> Finding:
    rule = rule_id(issue.tool, issue.check)
    snippet = clip_text(" ".join(issue.detail.split()), MAX_SNIPPET_CHARS)
    return Finding(
        id=compute_fingerprint(rule, target, snippet, issue.check),
        rule_id=rule,
        title=clip_text(issue.title, MAX_TITLE_CHARS),
        category="web",
        severity=issue.severity,
        cwe=issue.cwe,
        owasp=issue.owasp,
        location=Location(path=target, line=1, column=1),
        evidence=Evidence(snippet=snippet, context_start=1, context=(snippet,)),
        remediation=issue.remediation,
        standards=issue.standards,
    )
