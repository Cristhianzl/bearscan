import os
import re
import subprocess
from collections.abc import Callable, Container
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError

from bearscan.adapters.errors import ToolError
from bearscan.core.models import Evidence, Finding
from bearscan.core.process import Runner

EvidenceFn = Callable[[str, int], Evidence | None]
DETAIL_CHARS = 300
UNSAFE_RULE_CHARS = re.compile(r"[^a-z0-9._-]+")


class ToolModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binaries: tuple[str, ...]
    linux_install: str
    macos_install: str
    timeout_s: float
    superseded_by: str | None = None


@dataclass(frozen=True)
class ToolContext:
    target: str
    executable: str
    workdir: Path
    runner: Runner
    timeout_s: float
    evidence: EvidenceFn | None = None
    verify_secrets: bool = False
    active: bool = False

    def invoke(self, args: list[str], cwd: Path | None = None) -> "subprocess.CompletedProcess[str]":
        return self.runner([self.executable, *args], "", cwd or self.workdir, os.environ, self.timeout_s)


@dataclass(frozen=True)
class ToolOutcome:
    findings: tuple[Finding, ...]
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Adapter:
    spec: ToolSpec
    run: Callable[[ToolContext], ToolOutcome]


def require_exit(
    completed: "subprocess.CompletedProcess[str]", tool: str, accepted: Container[int] = (0,)
) -> None:
    if completed.returncode not in accepted:
        detail = (completed.stderr or completed.stdout).strip()[-DETAIL_CHARS:]
        raise ToolError(f"{tool} exited with code {completed.returncode}: {detail}")


def parse_json[T](schema: TypeAdapter[T], text: str, tool: str) -> T:
    try:
        return schema.validate_json(text)
    except ValidationError as exc:
        raise ToolError(f"{tool} output could not be read ({exc.error_count()} problems).") from exc


def read_report(path: Path, tool: str) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ToolError(f"{tool} did not write its report: {exc}") from exc


def rule_id(tool: str, check: str) -> str:
    return f"{tool}.{UNSAFE_RULE_CHARS.sub('-', check.lower()).strip('-') or 'finding'}"


def relative_to_root(path: str, root: Path) -> str:
    candidate = Path(path)
    if not candidate.is_absolute():
        return candidate.as_posix()
    for base, item in ((root, candidate), (root.resolve(), candidate.resolve())):
        if item.is_relative_to(base):
            return item.relative_to(base).as_posix()
    return candidate.as_posix()
