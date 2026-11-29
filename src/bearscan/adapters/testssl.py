import re

from pydantic import TypeAdapter

from bearscan.adapters.base import (
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    read_report,
    require_exit,
)
from bearscan.adapters.errors import ToolError
from bearscan.adapters.web import UrlIssue, build_url_finding, tls_endpoint
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="testssl.sh",
    binaries=("testssl", "testssl.sh"),
    linux_install="sudo apt install testssl.sh",
    macos_install="brew install testssl",
    timeout_s=1800.0,
)
REPORT_NAME = "testssl.json"
# Why: testssl.sh uses exit codes below 242 for normal runs and 242+ for its own errors.
FIRST_ERROR_EXIT = 242
SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
# Why: per-cipher and per-protocol rows repeat what the cipherlist_* and protocol rows already say.
REPEATED_ROWS = re.compile(r"^(cipher-|cipher_order-|cert_notAfter$|overall_grade$|engine_problem$)")
HEADER_ROWS = re.compile(r"^(HSTS|HPKP|security_headers|banner_|cookie_|X-|Content-Security|Cache-Control)")
PROTOCOL_ROWS = re.compile(r"^(SSLv2|SSLv3|TLS1|TLS1_1)$")
PROTOCOL_FIX = (
    "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; keep TLS 1.2 and 1.3 (Mozilla intermediate profile)."
)
CIPHER_FIX = "Remove anonymous, export, and obsolete cipher suites and enforce a server cipher order."
CERT_FIX = "Serve a certificate from a trusted CA that covers this host name, with its full chain."
HEADER_FIX = "Send the missing security headers (HSTS, CSP, X-Content-Type-Options) from the server or app."
VULNERABILITY_FIX = (
    "Update the TLS library and server, and disable the feature testssl.sh reports as vulnerable."
)


class TlsCheck(ToolModel):
    id: str
    severity: str = "INFO"
    finding: str = ""
    cwe: str = ""
    cve: str = ""


REPORT = TypeAdapter(list[TlsCheck])


def run_testssl(context: ToolContext) -> ToolOutcome:
    tls_endpoint(context.target)
    report = context.workdir / REPORT_NAME
    completed = context.invoke(
        ["--jsonfile", str(report), "--quiet", "--color", "0", "--warnings", "batch", context.target]
    )
    require_exit(completed, SPEC.name, range(FIRST_ERROR_EXIT))
    return parse_testssl_report(read_report(report, SPEC.name), context.target)


def parse_testssl_report(text: str, target: str) -> ToolOutcome:
    checks = parse_json(REPORT, text, SPEC.name)
    fatal = next((check for check in checks if check.severity == "FATAL"), None)
    if fatal is not None:
        raise ToolError(f"testssl.sh could not finish: {fatal.finding}")
    findings = tuple(
        build_url_finding(target, _issue(check))
        for check in checks
        if check.severity in SEVERITIES and not REPEATED_ROWS.match(check.id)
    )
    grade = next((check.finding for check in checks if check.id == "overall_grade"), None)
    return ToolOutcome(findings, (f"testssl.sh overall grade: {grade}",) if grade else ())


def _issue(check: TlsCheck) -> UrlIssue:
    is_header = bool(HEADER_ROWS.match(check.id))
    detail = f"{check.finding} ({check.cve})" if check.cve else check.finding
    return UrlIssue(
        tool=SPEC.name,
        check=check.id,
        title=f"{check.id}: {check.finding}",
        severity=SEVERITIES[check.severity],
        detail=detail,
        cwe=check.cwe or ("CWE-693" if is_header else "CWE-326"),
        owasp="A02:2025" if is_header else "A04:2025",
        remediation=_remediation(check.id, is_header),
    )


def _remediation(check_id: str, is_header: bool) -> str:
    if is_header:
        return HEADER_FIX
    if PROTOCOL_ROWS.match(check_id):
        return PROTOCOL_FIX
    if check_id.startswith("cipher"):
        return CIPHER_FIX
    return CERT_FIX if check_id.startswith("cert_") else VULNERABILITY_FIX
