from pathlib import Path

from pydantic import Field, JsonValue, TypeAdapter

from bearscan.adapters.base import (
    EvidenceFn,
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    relative_to_root,
    require_exit,
    rule_id,
)
from bearscan.adapters.mapping import as_strings, first_cwe, owasp_2025
from bearscan.adapters.standards import standards_for_cwe
from bearscan.core.fingerprint import compute_fingerprint
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.redaction import clip_text
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="semgrep",
    binaries=("semgrep",),
    linux_install="pipx install semgrep",
    macos_install="brew install semgrep",
    timeout_s=1800.0,
)
# Why: `--config auto` refuses to run with metrics off, so bearscan names registry rulesets explicitly.
RULESETS = ("p/default", "p/owasp-top-ten")
ACCEPTED_EXIT_CODES = (0, 1)
SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}
CODE_CATEGORY = "code"
DEFAULT_CWE = "CWE-noinfo"
AUDIT_SEGMENT = "audit"
DEFAULT_OWASP = "A06:2025"
MAX_TITLE_CHARS = 120
MAX_REMEDIATION_CHARS = 600


class SemgrepPosition(ToolModel):
    line: int = 1
    col: int = 1


class SemgrepExtra(ToolModel):
    message: str = ""
    severity: str = "WARNING"
    metadata: dict[str, JsonValue] = Field(default_factory=dict)


class SemgrepResult(ToolModel):
    check_id: str
    path: str
    start: SemgrepPosition = Field(default_factory=SemgrepPosition)
    extra: SemgrepExtra = Field(default_factory=SemgrepExtra)


class SemgrepReport(ToolModel):
    results: list[SemgrepResult] = Field(default_factory=list)
    errors: list[dict[str, JsonValue]] = Field(default_factory=list)


REPORT = TypeAdapter(SemgrepReport)


def run_semgrep(context: ToolContext) -> ToolOutcome:
    root = Path(context.target)
    args = ["scan", "--json", "--metrics", "off", "--disable-version-check", "--quiet"]
    for ruleset in RULESETS:
        args += ["--config", ruleset]
    completed = context.invoke([*args, "."], cwd=root)
    require_exit(completed, SPEC.name, ACCEPTED_EXIT_CODES)
    return parse_semgrep_report(completed.stdout, root, context.evidence)


def parse_semgrep_report(text: str, root: Path, evidence: EvidenceFn | None) -> ToolOutcome:
    report = parse_json(REPORT, text, SPEC.name)
    findings = (build_semgrep_finding(result, root, evidence) for result in report.results)
    notes = (
        (f"semgrep could not fully analyze {len(report.errors)} files or rules.",) if report.errors else ()
    )
    return ToolOutcome(tuple(finding for finding in findings if finding is not None), notes)


def build_semgrep_finding(result: SemgrepResult, root: Path, evidence: EvidenceFn | None) -> Finding | None:
    metadata = result.extra.metadata
    if metadata.get("category", "security") != "security" or "secrets" in result.check_id.split("."):
        # Why: secrets come from built-in rules, gitleaks, and trufflehog, which mask the value first.
        return None
    path = relative_to_root(result.path, root)
    line = max(result.start.line, 1)
    found = evidence(path, line) if evidence is not None else None
    proof = found or Evidence(snippet="", context_start=line, context=())
    message = " ".join(result.extra.message.split())
    rule = rule_id(SPEC.name, result.check_id)
    cwe = first_cwe(as_strings(metadata.get("cwe")), DEFAULT_CWE)
    return Finding(
        id=compute_fingerprint(rule, path, proof.snippet or str(line), ""),
        rule_id=rule,
        title=_first_sentence(message) or result.check_id.rsplit(".", 1)[-1],
        category=CODE_CATEGORY,
        severity=_severity(result),
        cwe=cwe,
        owasp=owasp_2025(as_strings(metadata.get("owasp")), DEFAULT_OWASP),
        location=Location(path=path, line=line, column=max(result.start.col, 1)),
        evidence=proof,
        remediation=clip_text(message, MAX_REMEDIATION_CHARS),
        standards=standards_for_cwe(cwe),
    )


def _first_sentence(message: str) -> str:
    return clip_text(message.split(". ", 1)[0].rstrip("."), MAX_TITLE_CHARS)


def _severity(result: SemgrepResult) -> Severity:
    # Why: semgrep "audit" rules mark code worth a look, not a confirmed weakness, so they rank as low.
    subcategories = as_strings(result.extra.metadata.get("subcategory"))
    if AUDIT_SEGMENT in result.check_id.split(".") or AUDIT_SEGMENT in subcategories:
        return Severity.LOW
    return SEVERITIES.get(result.extra.severity.upper(), Severity.MEDIUM)
