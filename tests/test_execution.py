import subprocess
from collections.abc import Callable

import pytest
from support import ScriptedRunner, completed

from bearscan.adapters.base import Adapter, ToolContext, ToolOutcome, ToolSpec
from bearscan.adapters.errors import ToolError
from bearscan.adapters.execution import Toolbox, install_hint, locate, run_adapters
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.severity import Severity


class RecordingObserver:
    def __init__(self) -> None:
        self.stages: list[str] = []
        self.warnings: list[str] = []

    def stage(self, message: str) -> None:
        self.stages.append(message)

    def warning(self, message: str) -> None:
        self.warnings.append(message)


def spec(name: str, superseded_by: str | None = None) -> ToolSpec:
    return ToolSpec(name, (name,), f"sudo apt install {name}", f"brew install {name}", 5.0, superseded_by)


def finding(finding_id: str) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="tool.check",
        title="Check",
        category="web",
        severity=Severity.LOW,
        cwe="CWE-200",
        owasp="A02:2025",
        location=Location(path="https://staging.example.com", line=1, column=1),
        evidence=Evidence(snippet="x", context_start=1, context=("x",)),
        remediation="Fix it.",
    )


def succeeding(context: ToolContext) -> ToolOutcome:
    return ToolOutcome((finding(context.executable),), ("note from tool",))


def failing(_: ToolContext) -> ToolOutcome:
    raise ToolError("tool exited with code 3: boom")


def timing_out(_: ToolContext) -> ToolOutcome:
    raise subprocess.TimeoutExpired(cmd="tool", timeout=5.0)


TOOLBOX = Toolbox(which=lambda name: f"/usr/bin/{name}", runner=ScriptedRunner(lambda _: completed()))


def test_should_mark_tool_missing_with_install_hint_when_binary_is_absent() -> None:
    report = run_adapters(
        [Adapter(spec("gitleaks"), succeeding)], "/repo", Toolbox(lambda _: None), RecordingObserver()
    )

    [status] = report.statuses
    assert (status.state, report.findings) == ("missing", ())
    assert status.detail.startswith("not installed; to enable it: ")
    assert "install gitleaks" in status.detail


def test_should_collect_findings_and_notes_when_tool_runs() -> None:
    observer = RecordingObserver()

    report = run_adapters([Adapter(spec("semgrep"), succeeding)], "/repo", TOOLBOX, observer)

    assert [f.id for f in report.findings] == ["/usr/bin/semgrep"]
    assert report.notes == ("note from tool",)
    assert report.statuses[0].state == "ran"
    assert report.statuses[0].findings == 1
    assert observer.stages == ["Running semgrep"]


@pytest.mark.parametrize(
    ("run", "detail"), [(failing, "tool exited with code 3: boom"), (timing_out, "timed out after 5s")]
)
def test_should_mark_failed_and_warn_when_tool_breaks(
    run: Callable[[ToolContext], ToolOutcome], detail: str
) -> None:
    observer = RecordingObserver()

    report = run_adapters([Adapter(spec("trufflehog"), run)], "/repo", TOOLBOX, observer)

    assert (report.statuses[0].state, report.statuses[0].detail) == ("failed", detail)
    assert observer.warnings == [f"trufflehog failed: {detail}"]


def test_should_skip_fallback_tool_when_preferred_tool_ran() -> None:
    adapters = [Adapter(spec("testssl.sh"), succeeding), Adapter(spec("sslscan", "testssl.sh"), succeeding)]

    report = run_adapters(adapters, "https://staging.example.com", TOOLBOX, RecordingObserver())

    assert [status.state for status in report.statuses] == ["ran", "skipped"]
    assert report.statuses[1].detail == "covered by testssl.sh"


def test_should_run_fallback_tool_when_preferred_tool_failed() -> None:
    adapters = [Adapter(spec("testssl.sh"), failing), Adapter(spec("sslscan", "testssl.sh"), succeeding)]

    report = run_adapters(adapters, "https://staging.example.com", TOOLBOX, RecordingObserver())

    assert [status.state for status in report.statuses] == ["failed", "ran"]


def test_should_try_each_binary_name_when_locating_a_tool() -> None:
    testssl = ToolSpec("testssl.sh", ("testssl", "testssl.sh"), "apt", "brew", 5.0)

    assert (
        locate(testssl, lambda name: "/opt/testssl.sh" if name == "testssl.sh" else None) == "/opt/testssl.sh"
    )
    assert install_hint(testssl) in {"to enable it: apt", "to enable it: brew"}
