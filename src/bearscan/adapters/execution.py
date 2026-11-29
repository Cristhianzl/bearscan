import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from bearscan.adapters.base import Adapter, EvidenceFn, ToolContext, ToolOutcome, ToolSpec
from bearscan.adapters.errors import ToolError, ToolSkippedError
from bearscan.core.models import Finding
from bearscan.core.process import Runner, run_command
from bearscan.core.run import ToolStatus


class ToolObserver(Protocol):
    def stage(self, message: str) -> None: ...

    def warning(self, message: str) -> None: ...


@dataclass(frozen=True)
class Toolbox:
    which: Callable[[str], str | None] = shutil.which
    runner: Runner = run_command
    verify_secrets: bool = False


@dataclass(frozen=True)
class ToolsReport:
    findings: tuple[Finding, ...]
    statuses: tuple[ToolStatus, ...]
    notes: tuple[str, ...]


def run_adapters(
    adapters: Sequence[Adapter],
    target: str,
    toolbox: Toolbox,
    observer: ToolObserver,
    evidence: EvidenceFn | None = None,
) -> ToolsReport:
    findings: list[Finding] = []
    statuses: list[ToolStatus] = []
    notes: list[str] = []
    for adapter in adapters:
        succeeded = {status.name for status in statuses if status.state == "ran"}
        if adapter.spec.superseded_by in succeeded:
            statuses.append(
                ToolStatus(
                    name=adapter.spec.name, state="skipped", detail=f"covered by {adapter.spec.superseded_by}"
                )
            )
            continue
        status, outcome = _run_adapter(adapter, target, toolbox, observer, evidence)
        statuses.append(status)
        if outcome is not None:
            findings.extend(outcome.findings)
            notes.extend(outcome.notes)
    return ToolsReport(tuple(findings), tuple(statuses), tuple(notes))


def _run_adapter(
    adapter: Adapter, target: str, toolbox: Toolbox, observer: ToolObserver, evidence: EvidenceFn | None
) -> tuple[ToolStatus, ToolOutcome | None]:
    spec = adapter.spec
    executable = locate(spec, toolbox.which)
    if executable is None:
        return ToolStatus(
            name=spec.name, state="missing", detail=f"not installed; {install_hint(spec)}"
        ), None
    observer.stage(f"Running {spec.name}")
    try:
        with tempfile.TemporaryDirectory(prefix="bearscan-tool-") as workdir:
            context = ToolContext(
                target,
                executable,
                Path(workdir),
                toolbox.runner,
                spec.timeout_s,
                evidence,
                toolbox.verify_secrets,
            )
            outcome = adapter.run(context)
    except ToolSkippedError as exc:
        return ToolStatus(name=spec.name, state="skipped", detail=str(exc)), None
    except subprocess.TimeoutExpired:
        detail = f"timed out after {spec.timeout_s:.0f}s"
    except (ToolError, OSError) as exc:
        detail = str(exc)
    else:
        return ToolStatus(name=spec.name, state="ran", findings=len(outcome.findings)), outcome
    observer.warning(f"{spec.name} failed: {detail}")
    return ToolStatus(name=spec.name, state="failed", detail=detail), None


def locate(spec: ToolSpec, which: Callable[[str], str | None]) -> str | None:
    return next((path for binary in spec.binaries if (path := which(binary)) is not None), None)


def install_hint(spec: ToolSpec) -> str:
    command = spec.macos_install if sys.platform == "darwin" else spec.linux_install
    return f"to enable it: {command}"
