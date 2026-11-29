import json
from pathlib import Path

from pydantic import JsonValue

from bearscan.core.models import Finding
from bearscan.core.run import ScanRun
from bearscan.core.severity import Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/cristhianzl/bearscan"
LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# Why: GitHub code scanning ranks alerts by this 0-10 score, using the same bands as CVSS.
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


def build_sarif(run: ScanRun) -> dict[str, JsonValue]:
    reported = [finding for finding in run.findings if finding.actionable]
    rules: dict[str, JsonValue] = {}
    for finding in reported:
        rules.setdefault(finding.rule_id, _rule(finding))
    driver: dict[str, JsonValue] = {
        "name": "bearscan",
        "version": run.tool_version,
        "informationUri": INFORMATION_URI,
        "rules": list(rules.values()),
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{"tool": {"driver": driver}, "results": [_result(finding) for finding in reported]}],
    }


def write_sarif(run: ScanRun, path: Path) -> None:
    path.write_text(json.dumps(build_sarif(run), indent=2), encoding="utf-8")


def _rule(finding: Finding) -> dict[str, JsonValue]:
    tags: list[JsonValue] = ["security", finding.cwe, finding.owasp, *finding.standards]
    return {
        "id": finding.rule_id,
        "name": finding.rule_id,
        "shortDescription": {"text": finding.title},
        "help": {"text": finding.remediation},
        "properties": {"tags": tags, "security-severity": SECURITY_SEVERITY[finding.severity]},
    }


def _result(finding: Finding) -> dict[str, JsonValue]:
    message = finding.title
    if finding.review is not None and finding.review.rationale:
        message = f"{finding.title}. {finding.review.rationale}"
    location: dict[str, JsonValue] = {
        "artifactLocation": {"uri": finding.location.path},
        "region": {"startLine": finding.location.line, "startColumn": finding.location.column},
    }
    return {
        "ruleId": finding.rule_id,
        "level": LEVELS[finding.severity],
        "message": {"text": message},
        "locations": [{"physicalLocation": location}],
        "partialFingerprints": {"bearscan/v1": finding.id},
        "properties": {"severity": finding.severity.value, "fileRole": finding.file_role},
    }
