from pathlib import Path

from pydantic import Field, TypeAdapter

from bearscan.adapters.base import ToolContext, ToolModel, ToolOutcome, ToolSpec, parse_json, require_exit
from bearscan.adapters.secrets import SecretHit, build_secret_finding, require_git_repository
from bearscan.core.models import Finding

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
    metadata: dict[str, dict[str, TrufflehogSource]] = Field(default_factory=dict, alias="SourceMetadata")


RESULT = TypeAdapter(TrufflehogResult)


def run_trufflehog(context: ToolContext) -> ToolOutcome:
    root = Path(context.target)
    require_git_repository(root)
    # Why: verification sends each secret to its provider's API; bearscan keeps secret scanning offline.
    completed = context.invoke(["git", root.resolve().as_uri(), "--json", "--no-update", "--no-verification"])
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
        findings.append(build_secret_finding(hit))
    return tuple(findings)
