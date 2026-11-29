import json
from pathlib import Path

import pytest
from support import ScriptedRunner, completed, tool_context

from bearscan.adapters.errors import ToolError, ToolSkippedError
from bearscan.adapters.sslscan import parse_sslscan_report
from bearscan.adapters.testssl import parse_testssl_report, run_testssl
from bearscan.adapters.web import tls_endpoint, validate_target_url
from bearscan.adapters.whatweb import parse_whatweb_report
from bearscan.core.severity import Severity

TARGET = "https://staging.example.com/"


def tls_row(check_id: str, severity: str, finding: str, **extra: str) -> dict[str, str]:
    return {
        "id": check_id,
        "ip": "staging/10.0.0.1",
        "port": "443",
        "severity": severity,
        "finding": finding,
        **extra,
    }


TESTSSL_REPORT = json.dumps(
    [
        tls_row("engine_problem", "WARN", "No engine or GOST support"),
        tls_row("TLS1", "LOW", "offered (deprecated)"),
        tls_row("TLS1_3", "OK", "offered with final"),
        tls_row("cipherlist_aNULL", "CRITICAL", "offered", cwe="CWE-327"),
        tls_row("cipher-tls1_x34", "CRITICAL", "TLSv1 x34 ADH-AES128-SHA"),
        tls_row("cert_chain_of_trust", "CRITICAL", "failed (self signed)."),
        tls_row("HSTS", "LOW", "not offered"),
        tls_row("overall_grade", "CRITICAL", "T"),
    ]
)

SSLSCAN_REPORT = """<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1.5">
 <ssltest host="staging.example.com" sniname="staging.example.com" port="443">
  <protocol type="ssl" version="3" enabled="0" />
  <protocol type="tls" version="1.0" enabled="1" />
  <protocol type="tls" version="1.3" enabled="1" />
  <renegotiation supported="1" secure="1" />
  <compression supported="0" />
  <heartbleed sslversion="TLSv1.2" vulnerable="0" />
  <cipher status="accepted" sslversion="TLSv1.0" bits="128" cipher="ADH-AES128-SHA" strength="anonymous" />
  <cipher status="accepted" sslversion="TLSv1.2" bits="128" cipher="ADH-AES128-SHA" strength="anonymous" />
  <cipher status="accepted" sslversion="TLSv1.2" bits="256" cipher="AECDH-AES256-SHA" strength="anonymous" />
  <cipher status="accepted" sslversion="TLSv1.3" cipher="TLS_AES_256_GCM_SHA384" strength="strong" />
  <certificates>
   <certificate type="short">
    <pk error="false" type="RSA" bits="2048" />
    <subject><![CDATA[staging.example.com]]></subject>
    <self-signed>true</self-signed>
    <expired>false</expired>
   </certificate>
  </certificates>
 </ssltest>
</document>
"""

WHATWEB_REPORT = json.dumps(
    [
        {
            "target": TARGET,
            "http_status": 200,
            "plugins": {
                "HTTPServer": {"string": ["SimpleHTTP/0.6 Python/3.14.10"]},
                "Python": {"version": ["3.14.10"]},
                "X-Powered-By": {"string": ["Express"]},
                "Apache": {"version": ["2.4.41"]},
                "Title": {"string": ["Home"]},
            },
        }
    ]
)


def test_should_accept_https_url_when_validating_target() -> None:
    assert validate_target_url(" https://staging.example.com/app ") == "https://staging.example.com/app"


@pytest.mark.parametrize(
    "url", ["ftp://staging.example.com", "staging.example.com", "https://admin:pw@staging.example.com"]
)
def test_should_reject_url_when_scheme_host_or_credentials_are_wrong(url: str) -> None:
    with pytest.raises(ValueError, match="--url"):
        validate_target_url(url)


def test_should_build_host_and_port_when_target_is_https() -> None:
    assert tls_endpoint("https://staging.example.com/") == "staging.example.com:443"
    assert tls_endpoint("https://[::1]:8443/") == "[::1]:8443"


def test_should_skip_tls_tools_when_target_is_plain_http(tmp_path: Path) -> None:
    context = tool_context("http://staging.example.com", ScriptedRunner(lambda _: completed()), tmp_path)

    with pytest.raises(ToolSkippedError, match="not HTTPS"):
        run_testssl(context)


def test_should_keep_actionable_rows_and_report_grade_when_parsing_testssl() -> None:
    outcome = parse_testssl_report(TESTSSL_REPORT, TARGET)

    checks = {finding.rule_id: finding for finding in outcome.findings}
    assert set(checks) == {
        "testssl.sh.tls1",
        "testssl.sh.cipherlist_anull",
        "testssl.sh.cert_chain_of_trust",
        "testssl.sh.hsts",
    }
    assert checks["testssl.sh.cipherlist_anull"].severity is Severity.CRITICAL
    assert checks["testssl.sh.cipherlist_anull"].cwe == "CWE-327"
    assert checks["testssl.sh.hsts"].owasp == "A02:2025"
    assert checks["testssl.sh.tls1"].location.path == TARGET
    assert outcome.notes == ("testssl.sh overall grade: T",)


def test_should_raise_tool_error_when_testssl_reports_a_fatal_problem() -> None:
    report = json.dumps([tls_row("scanProblem", "FATAL", "Can't connect to 10.0.0.1:443")])

    with pytest.raises(ToolError, match="Can't connect"):
        parse_testssl_report(report, TARGET)


def test_should_group_weak_ciphers_and_flag_legacy_protocols_when_parsing_sslscan() -> None:
    findings = {finding.rule_id: finding for finding in parse_sslscan_report(SSLSCAN_REPORT, TARGET)}

    assert set(findings) == {
        "sslscan.protocol-tlsv1.0",
        "sslscan.cipher-anonymous",
        "sslscan.cert-self-signed",
    }
    assert findings["sslscan.cipher-anonymous"].title == "Anonymous cipher suites accepted (2)"
    assert findings["sslscan.cipher-anonymous"].severity is Severity.CRITICAL
    assert findings["sslscan.protocol-tlsv1.0"].severity is Severity.MEDIUM


def test_should_raise_tool_error_when_sslscan_could_not_connect() -> None:
    with pytest.raises(ToolError, match="could not connect"):
        parse_sslscan_report("<document></document>", TARGET)


def test_should_report_version_disclosure_once_when_parsing_whatweb() -> None:
    titles = sorted(finding.title for finding in parse_whatweb_report(WHATWEB_REPORT, TARGET))

    assert titles == [
        "Apache 2.4.41 is disclosed",
        "HTTPServer header discloses SimpleHTTP/0.6 Python/3.14.10",
        "X-Powered-By header discloses Express",
    ]


def test_should_return_no_findings_when_whatweb_report_is_empty() -> None:
    assert parse_whatweb_report("", TARGET) == ()
