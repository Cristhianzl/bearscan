import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator

from bearscan.adapters.base import ToolContext, ToolOutcome, ToolSpec, read_report, require_exit
from bearscan.adapters.errors import ToolError
from bearscan.adapters.web import UrlIssue, build_url_finding, tls_endpoint
from bearscan.core.models import Finding
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="sslscan",
    binaries=("sslscan",),
    linux_install="sudo apt install sslscan",
    macos_install="brew install sslscan",
    timeout_s=300.0,
    superseded_by="testssl.sh",
)
REPORT_NAME = "sslscan.xml"
LEGACY_PROTOCOLS = {
    ("ssl", "2"): Severity.HIGH,
    ("ssl", "3"): Severity.HIGH,
    ("tls", "1.0"): Severity.MEDIUM,
    ("tls", "1.1"): Severity.MEDIUM,
}
WEAK_CIPHERS = {"null": Severity.CRITICAL, "anonymous": Severity.CRITICAL, "weak": Severity.HIGH}
CERTIFICATE_FLAGS = (
    ("expired", "Certificate has expired"),
    ("self-signed", "Certificate is self-signed"),
    ("not-yet-valid", "Certificate is not valid yet"),
)
MIN_RSA_BITS = 2048
PROTOCOL_FIX = (
    "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; keep TLS 1.2 and 1.3 (Mozilla intermediate profile)."
)
CIPHER_FIX = "Remove null, anonymous, and weak cipher suites from the TLS configuration."
CERT_FIX = (
    "Serve a valid certificate from a trusted CA that covers this host name, with a 2048-bit or larger key."
)
SERVER_FIX = "Update the TLS library and disable the insecure feature in the server configuration."


def run_sslscan(context: ToolContext) -> ToolOutcome:
    endpoint = tls_endpoint(context.target)
    report = context.workdir / REPORT_NAME
    completed = context.invoke(["--no-colour", f"--xml={report}", endpoint])
    require_exit(completed, SPEC.name)
    return ToolOutcome(parse_sslscan_report(read_report(report, SPEC.name), context.target))


def parse_sslscan_report(text: str, target: str) -> tuple[Finding, ...]:
    try:
        # Why: the XML comes from the local sslscan binary, and expat neither resolves external entities
        # nor expands nested entity definitions, so a hostile certificate field cannot exploit the parser.
        document = ElementTree.fromstring(text)  # noqa: S314
    except ElementTree.ParseError as exc:
        raise ToolError(f"sslscan output could not be read: {exc}") from exc
    test = document.find("ssltest")
    if test is None:
        raise ToolError("sslscan could not connect to the target.")
    issues = [*_handshake_issues(test), *_cipher_issues(test), *_certificate_issues(test)]
    return tuple(build_url_finding(target, issue) for issue in issues)


def _handshake_issues(test: ElementTree.Element) -> Iterator[UrlIssue]:
    for protocol in test.iter("protocol"):
        key = (protocol.get("type", ""), protocol.get("version", ""))
        if protocol.get("enabled") == "1" and key in LEGACY_PROTOCOLS:
            name = f"{key[0].upper()}v{key[1]}"
            yield UrlIssue(
                tool=SPEC.name,
                check=f"protocol-{name}",
                title=f"{name} is enabled",
                severity=LEGACY_PROTOCOLS[key],
                detail=f"{name} accepted",
                remediation=PROTOCOL_FIX,
                cwe="CWE-327",
            )
    if any(probe.get("vulnerable") == "1" for probe in test.iter("heartbleed")):
        yield UrlIssue(
            tool=SPEC.name,
            check="heartbleed",
            title="Vulnerable to Heartbleed",
            severity=Severity.CRITICAL,
            detail="CVE-2014-0160",
            remediation=SERVER_FIX,
            cwe="CWE-119",
        )
    renegotiation = test.find("renegotiation")
    if (
        renegotiation is not None
        and renegotiation.get("supported") == "1"
        and renegotiation.get("secure") == "0"
    ):
        yield UrlIssue(
            tool=SPEC.name,
            check="insecure-renegotiation",
            title="Insecure TLS renegotiation is allowed",
            severity=Severity.MEDIUM,
            detail="renegotiation supported, not secure",
            remediation=SERVER_FIX,
        )
    compression = test.find("compression")
    if compression is not None and compression.get("supported") == "1":
        yield UrlIssue(
            tool=SPEC.name,
            check="compression",
            title="TLS compression is enabled (CRIME)",
            severity=Severity.MEDIUM,
            detail="CVE-2012-4929",
            remediation=SERVER_FIX,
        )


def _cipher_issues(test: ElementTree.Element) -> Iterator[UrlIssue]:
    accepted: dict[str, set[str]] = {}
    for cipher in test.iter("cipher"):
        strength = cipher.get("strength", "")
        if strength in WEAK_CIPHERS:
            accepted.setdefault(strength, set()).add(cipher.get("cipher", "?"))
    for strength, names in accepted.items():
        yield UrlIssue(
            tool=SPEC.name,
            check=f"cipher-{strength}",
            title=f"{strength.capitalize()} cipher suites accepted ({len(names)})",
            severity=WEAK_CIPHERS[strength],
            detail=", ".join(sorted(names)),
            remediation=CIPHER_FIX,
            cwe="CWE-327",
        )


def _certificate_issues(test: ElementTree.Element) -> Iterator[UrlIssue]:
    certificate = test.find("./certificates/certificate")
    if certificate is None:
        return
    subject = (certificate.findtext("subject") or "").strip()
    for flag, title in CERTIFICATE_FLAGS:
        if certificate.findtext(flag) == "true":
            yield UrlIssue(
                tool=SPEC.name,
                check=f"cert-{flag}",
                title=title,
                severity=Severity.HIGH,
                detail=f"subject {subject}",
                remediation=CERT_FIX,
                cwe="CWE-295",
            )
    key = certificate.find("pk")
    bits = key.get("bits", "") if key is not None else ""
    if key is not None and key.get("type") == "RSA" and bits.isdigit() and int(bits) < MIN_RSA_BITS:
        yield UrlIssue(
            tool=SPEC.name,
            check="cert-weak-key",
            title=f"Certificate uses a {bits}-bit RSA key",
            severity=Severity.HIGH,
            detail=f"subject {subject}",
            remediation=CERT_FIX,
        )
