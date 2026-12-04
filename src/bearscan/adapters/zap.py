import json
import re
import socket
from html import unescape

from pydantic import Field, JsonValue, TypeAdapter

from bearscan.adapters.base import (
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    read_report,
    require_exit,
)
from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.core.models import Finding
from bearscan.core.severity import Severity
from bearscan.evidence.inspect import redact_text

SPEC = ToolSpec(
    name="zap",
    # Why: the macOS package only installs the app, so its launcher is never on the PATH.
    binaries=("zap.sh", "zaproxy", "/Applications/ZAP.app/Contents/Java/zap.sh"),
    linux_install="sudo apt install zaproxy",
    macos_install="brew install --cask zap",
    timeout_s=1800.0,
)
REPORT_NAME = "zap-report.json"
CONTEXT_NAME = "bearscan"
LOOPBACK = "127.0.0.1"
ACCEPTED_EXITS = (0, 2)
MAX_JOB_MINUTES = 10
REQUEST_DELAY_MS = 50
# Why: an allow-list, so rules that flood or crash the server (buffer overflow, entity expansion) never run.
ACTIVE_RULES = {
    6: "Path Traversal",
    20019: "External Redirect",
    40003: "CRLF Injection",
    40012: "Cross Site Scripting (Reflected)",
    40018: "SQL Injection",
    90019: "Server Side Code Injection",
    90020: "Remote OS Command Injection",
    90035: "Server Side Template Injection",
}
SEVERITIES = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}
INJECTION_CWES = frozenset({"CWE-78", "CWE-79", "CWE-89", "CWE-94", "CWE-113", "CWE-1336"})
ACCESS_CWES = frozenset({"CWE-22", "CWE-352", "CWE-601", "CWE-918"})
DEFAULT_CWE = "CWE-16"
DEFAULT_FIX = "Review the ZAP alert for this page."
HTML_TAG = re.compile(r"<[^>]+>")


class ZapInstance(ToolModel):
    uri: str
    method: str = "GET"
    param: str = ""


class ZapAlert(ToolModel):
    plugin_id: str = Field(alias="pluginid")
    name: str = Field(alias="alert")
    risk_code: str = Field(default="0", alias="riskcode")
    cwe_id: str = Field(default="", alias="cweid")
    solution: str = ""
    instances: tuple[ZapInstance, ...] = Field(min_length=1)


class ZapSite(ToolModel):
    alerts: tuple[ZapAlert, ...] = ()


class ZapReport(ToolModel):
    site: tuple[ZapSite, ...] = ()


REPORT = TypeAdapter(ZapReport)


def run_zap(context: ToolContext) -> ToolOutcome:
    plan = context.workdir / "zap-plan.yaml"
    # Why: ZAP reads YAML plans, and JSON is valid YAML.
    plan.write_text(json.dumps(build_plan(context)), encoding="utf-8")
    home = context.workdir / "zap-home"
    args = ["-cmd", "-silent", "-dir", str(home), "-host", LOOPBACK, "-port", str(_free_port())]
    completed = context.invoke([*args, "-autorun", str(plan)])
    require_exit(completed, SPEC.name, ACCEPTED_EXITS)
    findings = parse_zap_report(read_report(context.workdir / REPORT_NAME, SPEC.name))
    notes = () if context.active else ("ZAP only read the site; its active attacks are off by default.",)
    return ToolOutcome(findings, notes)


def _free_port() -> int:
    # Why: ZAP always opens a proxy, by default on 8080, the port `bearscan model serve` uses.
    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        port: int = probe.getsockname()[1]
        return port


def build_plan(context: ToolContext) -> dict[str, JsonValue]:
    jobs: list[JsonValue] = [
        {"type": "spider", "parameters": {"maxDuration": MAX_JOB_MINUTES, "postForm": False}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": MAX_JOB_MINUTES}},
    ]
    if context.active:
        jobs.append(_active_job())
    report = {"template": "traditional-json", "reportDir": str(context.workdir), "reportFile": REPORT_NAME}
    jobs.append({"type": "report", "parameters": {**report}})
    return {
        "env": {
            "contexts": [{"name": CONTEXT_NAME, "urls": [context.target]}],
            "parameters": {"failOnError": True, "progressToStdout": True},
        },
        "jobs": jobs,
    }


def _active_job() -> JsonValue:
    return {
        "type": "activeScan",
        "parameters": {
            "maxScanDurationInMins": MAX_JOB_MINUTES,
            "delayInMs": REQUEST_DELAY_MS,
            "threadPerHost": 2,
        },
        "policyDefinition": {
            "defaultThreshold": "Off",
            "rules": [
                {"id": rule, "name": name, "strength": "Low", "threshold": "Medium"}
                for rule, name in ACTIVE_RULES.items()
            ],
        },
    }


def parse_zap_report(text: str) -> tuple[Finding, ...]:
    report = parse_json(REPORT, text, SPEC.name)
    return tuple(_finding(alert) for site in report.site for alert in site.alerts)


def _finding(alert: ZapAlert) -> Finding:
    first = min(alert.instances, key=lambda instance: (instance.uri, instance.method, instance.param))
    # Why: crawled addresses can carry session tokens in their query string.
    url = redact_text(first.uri)
    cwe = f"CWE-{alert.cwe_id}" if alert.cwe_id.isdigit() and alert.cwe_id != "0" else DEFAULT_CWE
    parameter = f" (parameter {first.param})" if first.param else ""
    issue = UrlIssue(
        tool=SPEC.name,
        check=alert.plugin_id,
        title=alert.name,
        severity=SEVERITIES.get(alert.risk_code, Severity.LOW),
        detail=f"{first.method} {url}{parameter}",
        remediation=" ".join(unescape(HTML_TAG.sub(" ", alert.solution)).split()) or DEFAULT_FIX,
        cwe=cwe,
        owasp=_owasp(cwe),
    )
    return build_url_finding(url, issue)


def _owasp(cwe: str) -> str:
    if cwe in INJECTION_CWES:
        return "A05:2025"
    return "A01:2025" if cwe in ACCESS_CWES else "A02:2025"
