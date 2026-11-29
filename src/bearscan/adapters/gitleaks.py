from pathlib import Path

from pydantic import Field, TypeAdapter

from bearscan.adapters.base import (
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    read_report,
    require_exit,
)
from bearscan.adapters.secrets import SecretHit, build_secret_finding, require_git_repository
from bearscan.core.models import Finding

SPEC = ToolSpec(
    name="gitleaks",
    binaries=("gitleaks",),
    linux_install="sudo apt install gitleaks",
    macos_install="brew install gitleaks",
    timeout_s=900.0,
)
REPORT_NAME = "gitleaks.json"


class GitleaksLeak(ToolModel):
    rule: str = Field(alias="RuleID")
    file: str = Field(alias="File")
    line: int = Field(default=1, alias="StartLine")
    column: int = Field(default=1, alias="StartColumn")
    secret: str = Field(default="", alias="Secret")
    match: str = Field(default="", alias="Match")
    commit: str = Field(default="", alias="Commit")


REPORT = TypeAdapter(list[GitleaksLeak])


def run_gitleaks(context: ToolContext) -> ToolOutcome:
    root = Path(context.target)
    require_git_repository(root)
    report = context.workdir / REPORT_NAME
    completed = context.invoke(
        [
            "git",
            "--report-format",
            "json",
            "--report-path",
            str(report),
            "--exit-code",
            "0",
            "--no-banner",
            "--log-level",
            "error",
            str(root),
        ]
    )
    require_exit(completed, SPEC.name)
    return ToolOutcome(parse_gitleaks_report(read_report(report, SPEC.name)))


def parse_gitleaks_report(text: str) -> tuple[Finding, ...]:
    return tuple(
        build_secret_finding(
            SecretHit(
                tool=SPEC.name,
                rule=leak.rule,
                path=leak.file,
                line=leak.line,
                column=leak.column,
                secret=leak.secret,
                commit=leak.commit,
                excerpt=leak.match,
            )
        )
        for leak in parse_json(REPORT, text, SPEC.name)
    )
