from pathlib import Path

from pydantic import Field, TypeAdapter

from bearscan.adapters.base import (
    EvidenceFn,
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    read_report,
    relative_to_root,
    require_exit,
    rule_id,
)
from bearscan.checks.files import IGNORED_DIRS
from bearscan.core.fingerprint import compute_fingerprint
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="trivy",
    binaries=("trivy",),
    linux_install="sudo apt install trivy",
    macos_install="brew install trivy",
    timeout_s=900.0,
)
REPORT_NAME = "trivy.json"
# Why: below the 15-minute process timeout, so trivy reports its own error instead of being killed.
TRIVY_TIMEOUT = "14m"
SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
# Why: trivy misconfiguration checks carry no CWE; these IDs have an unambiguous one.
KNOWN_CWES = {"DS-0002": "CWE-250", "KSV-0017": "CWE-250", "KSV-0001": "CWE-250"}
SUPPLY_CHAIN_CHECKS = frozenset({"DS-0001"})


class TrivyCause(ToolModel):
    start_line: int = Field(default=1, alias="StartLine")


class TrivyMisconfiguration(ToolModel):
    id: str = Field(alias="ID")
    title: str = Field(default="", alias="Title")
    message: str = Field(default="", alias="Message")
    resolution: str = Field(default="", alias="Resolution")
    severity: str = Field(default="MEDIUM", alias="Severity")
    status: str = Field(default="FAIL", alias="Status")
    url: str = Field(default="", alias="PrimaryURL")
    cause: TrivyCause = Field(default_factory=TrivyCause, alias="CauseMetadata")


class TrivyResult(ToolModel):
    target: str = Field(alias="Target")
    misconfigurations: list[TrivyMisconfiguration] | None = Field(default=None, alias="Misconfigurations")


class TrivyReport(ToolModel):
    results: list[TrivyResult] | None = Field(default=None, alias="Results")


REPORT = TypeAdapter(TrivyReport)


def run_trivy(context: ToolContext) -> ToolOutcome:
    root = Path(context.target)
    report = context.workdir / REPORT_NAME
    args = ["fs", "--scanners", "misconfig", "--format", "json", "--quiet", "--timeout", TRIVY_TIMEOUT]
    # Why: trivy ignores .gitignore, so dependency folders (often gigabytes of node_modules) made it time out.
    for folder in sorted(IGNORED_DIRS):
        args += ["--skip-dirs", f"**/{folder}"]
    require_exit(context.invoke([*args, "--output", str(report), "."], cwd=root), SPEC.name)
    return ToolOutcome(parse_trivy_report(read_report(report, SPEC.name), root, context.evidence))


def parse_trivy_report(text: str, root: Path, evidence: EvidenceFn | None) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for result in parse_json(REPORT, text, SPEC.name).results or []:
        path = relative_to_root(result.target, root)
        for check in result.misconfigurations or []:
            if check.status.upper() == "FAIL":
                findings.append(_finding(path, check, evidence))
    return tuple(findings)


def _finding(path: str, check: TrivyMisconfiguration, evidence: EvidenceFn | None) -> Finding:
    line = max(check.cause.start_line, 1)
    found = evidence(path, line) if evidence is not None else None
    proof = found or Evidence(snippet=check.message, context_start=line, context=(check.message,))
    rule = rule_id(SPEC.name, check.id)
    remediation = f"{check.resolution}. See {check.url}" if check.url else check.resolution
    return Finding(
        id=compute_fingerprint(rule, path, proof.snippet or str(line), ""),
        rule_id=rule,
        title=check.message or check.title,
        category="configuration",
        severity=SEVERITIES.get(check.severity.upper(), Severity.LOW),
        cwe=KNOWN_CWES.get(check.id, "CWE-noinfo"),
        owasp="A03:2025" if check.id in SUPPLY_CHAIN_CHECKS else "A02:2025",
        location=Location(path=path, line=line, column=1),
        evidence=proof,
        remediation=remediation,
    )
