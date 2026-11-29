from pathlib import Path

from pydantic import Field, TypeAdapter

from bearscan.adapters.base import ToolContext, ToolModel, ToolOutcome, ToolSpec, parse_json, require_exit
from bearscan.adapters.secrets import SecretHit, build_secret_finding, require_git_repository
from bearscan.core.models import Finding
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="trufflehog",
    binaries=("trufflehog",),
    linux_install="sudo apt install trufflehog",
    macos_install="brew install trufflehog",
    timeout_s=900.0,
)


class TrufflehogSource(ToolModel):
    commit: str = ""
    file: str = ""
    line: int = 1


class TrufflehogResult(ToolModel):
    detector: str = Field(default="", alias="DetectorName")
    raw: str = Field(default="", alias="Raw")
    verified: bool = Field(default=False, alias="Verified")
    metadata: dict[str, dict[str, TrufflehogSource]] = Field(default_factory=dict, alias="SourceMetadata")


RESULT = TypeAdapter(TrufflehogResult)


def run_trufflehog(context: ToolContext) -> ToolOutcome:
    root = Path(context.target)
    require_git_repository(root)
    args = ["git", root.resolve().as_uri(), "--json", "--no-update"]
    # Why: verification sends each candidate to its provider's API, so it only runs with --verify-secrets.
    if not context.verify_secrets:
        args.append("--no-verification")
    completed = context.invoke(args)
    require_exit(completed, SPEC.name)
    return ToolOutcome(parse_trufflehog_output(completed.stdout))


def parse_trufflehog_output(text: str) -> tuple[Finding, ...]:
    findings: list[Finding] = []
    for line in text.splitlines():
        if not line.lstrip().startswith("{"):
            continue
        result = parse_json(RESULT, line, SPEC.name)
        if not result.detector or not result.raw:
            continue
        source = next(iter(result.metadata.get("Data", {}).values()), TrufflehogSource())
        hit = SecretHit(
            tool=SPEC.name,
            rule=result.detector,
            path=source.file,
            line=source.line,
            column=1,
            secret=result.raw,
            commit=source.commit,
            excerpt=result.raw,
        )
        finding = build_secret_finding(hit)
        if result.verified:
            title = f"Live secret confirmed by its provider: {result.detector}"
            finding = finding.model_copy(update={"severity": Severity.CRITICAL, "title": title})
        findings.append(finding)
    return tuple(findings)
