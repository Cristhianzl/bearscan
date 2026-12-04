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
from bearscan.adapters.mapping import as_strings, first_cwe
from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.core.models import Finding
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="nuclei",
    binaries=("nuclei",),
    linux_install="sudo apt install nuclei",
    macos_install="brew install nuclei",
    timeout_s=900.0,
)
REPORT_NAME = "nuclei.jsonl"
# Why: only templates that read configuration and exposed files; exploit templates (traversal, injection,
# CVE payloads) also carry exposure tags, so their classes are excluded by name.
SAFE_TAGS = "exposure,misconfig,config,cors,cookie,disclosure,headers,ssl,tls"
EXCLUDED_TAGS = (
    "intrusive,dos,fuzz,bruteforce,brute-force,oast,cve,rce,lfi,rfi,traversal,sqli,xss,ssrf,ssti,xxe,"
    "injection,deserialization,auth-bypass,default-login"
)
# Why: some misconfiguration templates create accounts, log in, or delete records to prove their point.
READ_ONLY_METHODS = "^[^A-Z]*((GET|HEAD|OPTIONS)[^A-Z]*)+$"
# Why: these templates send any token they find to its provider to check that it works.
VERIFYING_TEMPLATES = "http/exposures/tokens/"
NO_TEMPLATES = "no templates provided"
RATE_LIMIT = "20"
SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
}
DEFAULT_FIX = "Remove the exposed file or setting from the web server, or deny access to it."


class NucleiInfo(ToolModel):
    name: str = ""
    severity: str = "low"
    remediation: str = ""
    classification: dict[str, JsonValue] = Field(default_factory=dict)


class NucleiResult(ToolModel):
    template_id: str = Field(alias="template-id")
    matched_at: str = Field(default="", alias="matched-at")
    info: NucleiInfo = Field(default_factory=NucleiInfo)


RESULT = TypeAdapter(NucleiResult)


def run_nuclei(context: ToolContext) -> ToolOutcome:
    report = context.workdir / REPORT_NAME
    args = ["-u", context.target, "-jsonl", "-silent", "-nc", "-duc", "-ni", "-o", str(report)]
    args += ["-severity", "low,medium,high,critical", "-tags", SAFE_TAGS, "-etags", EXCLUDED_TAGS]
    args += ["-tc", f"regex('{READ_ONLY_METHODS}', http_method)", "-et", VERIFYING_TEMPLATES]
    args += ["-rl", RATE_LIMIT, "-timeout", "10"]
    completed = context.invoke(args)
    notes: tuple[str, ...] = ()
    if completed.returncode != 0 and NO_TEMPLATES in completed.stdout + completed.stderr:
        # Why: a fresh nuclei install has no templates, and -duc keeps it from fetching them on its own.
        require_exit(context.invoke(["-update-templates", "-silent"]), SPEC.name)
        completed = context.invoke(args)
        notes = ("nuclei templates were downloaded on this first run.",)
    require_exit(completed, SPEC.name)
    text = read_report(report, SPEC.name) if report.exists() else ""
    return ToolOutcome(parse_nuclei_report(text), notes)


def parse_nuclei_report(text: str) -> tuple[Finding, ...]:
    grouped: dict[str, list[NucleiResult]] = {}
    for line in text.splitlines():
        if line.strip():
            result = parse_json(RESULT, line, SPEC.name)
            grouped.setdefault(result.matched_at, []).append(result)
    return tuple(_finding(url, results) for url, results in grouped.items())


def _finding(url: str, results: list[NucleiResult]) -> Finding:
    ranked = sorted(results, key=lambda r: SEVERITIES.get(r.info.severity.lower(), Severity.LOW).rank)
    best = ranked[0]
    issue = UrlIssue(
        tool=SPEC.name,
        check=best.template_id,
        title=f"{best.info.name} at {url}",
        severity=SEVERITIES.get(best.info.severity.lower(), Severity.LOW),
        detail=url,
        remediation=" ".join(best.info.remediation.split()) or DEFAULT_FIX,
        cwe=first_cwe(
            [label.upper() for label in as_strings(best.info.classification.get("cwe-id"))], "CWE-200"
        ),
        owasp="A02:2025",
    )
    finding = build_url_finding(url, issue)
    related = tuple(dict.fromkeys(f"nuclei.{r.template_id}" for r in ranked[1:]))
    return finding.model_copy(update={"related_rules": related}) if related else finding
