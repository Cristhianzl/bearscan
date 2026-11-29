from collections.abc import Iterator
from pathlib import Path

from pydantic import Field, JsonValue, TypeAdapter

from bearscan.adapters.base import (
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    relative_to_root,
    require_exit,
    rule_id,
)
from bearscan.adapters.mapping import as_strings, first_cwe, severity_from_cvss, text_field
from bearscan.adapters.osv_schema import OsvGroup, OsvPackage, OsvVulnerability
from bearscan.core.fingerprint import compute_fingerprint
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.redaction import clip_text
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="osv-scanner",
    binaries=("osv-scanner",),
    linux_install="download it from https://github.com/google/osv-scanner/releases",
    macos_install="brew install osv-scanner",
    timeout_s=900.0,
)
DEPENDENCY_CATEGORY = "dependencies"
VULNERABILITIES_FOUND = 1
NO_PACKAGES_FOUND = 128
NO_PACKAGES_NOTE = "osv-scanner found no lockfiles or manifests to check."
ADVISORY_SEVERITIES = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
MAX_TITLE_CHARS = 120


class OsvResult(ToolModel):
    source: dict[str, JsonValue] = Field(default_factory=dict)
    packages: list[OsvPackage] = Field(default_factory=list)


class OsvReport(ToolModel):
    results: list[OsvResult] = Field(default_factory=list)


REPORT = TypeAdapter(OsvReport)


def run_osv_scanner(context: ToolContext) -> ToolOutcome:
    root = Path(context.target)
    completed = context.invoke(["scan", "source", "--format", "json", "--recursive", str(root)])
    if completed.returncode == NO_PACKAGES_FOUND:
        return ToolOutcome((), (NO_PACKAGES_NOTE,))
    require_exit(completed, SPEC.name, (0, VULNERABILITIES_FOUND))
    return ToolOutcome(tuple(parse_osv_report(completed.stdout, root)))


def parse_osv_report(text: str, root: Path) -> Iterator[Finding]:
    for result in parse_json(REPORT, text, SPEC.name).results:
        source = relative_to_root(text_field(result.source, "path"), root)
        for package in result.packages:
            advisories = {vulnerability.id: vulnerability for vulnerability in package.vulnerabilities}
            for group in package.groups:
                yield _group_finding(source, package, group, advisories)


def _group_finding(
    source: str, package: OsvPackage, group: OsvGroup, advisories: dict[str, OsvVulnerability]
) -> Finding:
    name, version, ecosystem = (text_field(package.package, key) for key in ("name", "version", "ecosystem"))
    primary = group.ids[0] if group.ids else "unknown"
    advisory = next((advisories[i] for i in group.ids if i in advisories), None)
    fixed = _fixed_version(advisory, name) if advisory is not None else None
    advice = f"Upgrade {name} to {fixed} or later." if fixed else f"No fixed release of {name} is listed yet."
    summary = advisory.summary if advisory is not None and advisory.summary else primary
    cwes = as_strings(advisory.database_specific.get("cwe_ids")) if advisory is not None else []
    snippet = f"{name} {version} ({ecosystem})"
    return Finding(
        id=compute_fingerprint(rule_id(SPEC.name, primary), source, snippet, ""),
        rule_id=rule_id(SPEC.name, primary),
        title=clip_text(f"{name} {version}: {summary}", MAX_TITLE_CHARS),
        category=DEPENDENCY_CATEGORY,
        severity=_severity(group, advisory),
        cwe=first_cwe(cwes, "CWE-1395"),
        owasp="A03:2025",
        location=Location(path=source, line=1, column=1),
        evidence=Evidence(snippet=snippet, context_start=1, context=(snippet,)),
        remediation=f"{advice} Advisories: {', '.join(sorted({*group.ids, *group.aliases}))}.",
    )


def _severity(group: OsvGroup, advisory: OsvVulnerability | None) -> Severity:
    from_score = severity_from_cvss(group.max_severity)
    if from_score is not None:
        return from_score
    label = text_field(advisory.database_specific, "severity") if advisory is not None else ""
    return ADVISORY_SEVERITIES.get(label.upper(), Severity.MEDIUM)


def _fixed_version(advisory: OsvVulnerability, name: str) -> str | None:
    fixes = [
        text_field(event, "fixed")
        for affected in advisory.affected
        if text_field(affected.package, "name") == name
        for version_range in affected.ranges
        for event in version_range.events
        if text_field(event, "fixed")
    ]
    return fixes[-1] if fixes else None
