import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
from support import FakeProvider, ScriptedRunner, completed
from typer.testing import CliRunner

from bearscan.adapters.execution import Toolbox
from bearscan.agents.orchestrator import run_agent_scan
from bearscan.agents.planner_worker import AgentLimits
from bearscan.cli.app import app
from bearscan.core.run import ScanRun, ToolStatus
from bearscan.llm.base import LLMResponse, StructuredRequest
from bearscan.llm.errors import LLMUnavailableError
from bearscan.web.checks import WebReport

SITE = "https://staging.example.com"
WIDE_TERMINAL = {"COLUMNS": "200", "NO_COLOR": "1"}
FAKE_TOOL = '#!/bin/sh\nprintf "%s\\n" "$*" >> "$0.log"\n'


@pytest.fixture
def nuclei_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    tool = tmp_path / "bin" / "nuclei"
    tool.parent.mkdir()
    tool.write_text(FAKE_TOOL, encoding="utf-8")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(tool.parent))
    monkeypatch.setattr("bearscan.core.store.default_runs_dir", lambda: tmp_path / "runs")
    monkeypatch.setattr("bearscan.agents.orchestrator.run_web_checks", mapped_site)
    return tmp_path / "bin" / "nuclei.log"


def mapped_site(target: str, stage: Callable[[str], None]) -> WebReport:
    status = ToolStatus(name="playwright", state="ran")
    return WebReport((), (), status, pages=(f"{target}/", f"{target}/admin?token=abc"))


def test_should_run_the_planned_scanner_when_agent_is_set(
    nuclei_log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def plan(_: StructuredRequest) -> LLMResponse:
        return LLMResponse(data={"checks": [{"tool": "nuclei", "page": 2}]})

    monkeypatch.setattr("bearscan.cli.audits.build_provider", lambda _: FakeProvider(plan))

    result = CliRunner().invoke(app, ["scan", "--url", SITE, "--agent", "planner-worker"], env=WIDE_TERMINAL)

    assert result.exit_code == 0, result.output
    targets = [line.split()[1] for line in nuclei_log.read_text(encoding="utf-8").splitlines()]
    assert targets == [SITE, f"{SITE}/admin"]


@pytest.mark.parametrize(
    "args",
    [
        ["--url", SITE, "--agent", "plnner"],
        ["--agent", "planner-worker"],
        ["--path", ".", "--agent", "planner-worker"],
        ["--url", SITE, "--agent", "planner-worker", "--no-review"],
        ["--url", SITE, "--agent", "planner-worker", "--docker"],
    ],
)
def test_should_exit_with_usage_error_when_agent_cannot_run(nuclei_log: Path, args: list[str]) -> None:
    result = CliRunner().invoke(app, ["scan", *args], env=WIDE_TERMINAL)

    assert result.exit_code == 2
    assert not nuclei_log.exists()


class SilentObserver:
    def stage(self, message: str) -> None:
        return

    def review_progress(self, done: int, total: int) -> None:
        return

    def warning(self, message: str) -> None:
        return


def exposed_admin(argv: list[str]) -> "subprocess.CompletedProcess[str]":
    url = argv[argv.index("-u") + 1]
    report = f'{{"template-id": "git-config", "matched-at": "{url}/.git/config"}}' if "admin" in url else ""
    Path(argv[argv.index("-o") + 1]).write_text(report, encoding="utf-8")
    return completed()


def scan_with(plan: Callable[[StructuredRequest], LLMResponse], monkeypatch: pytest.MonkeyPatch) -> ScanRun:
    monkeypatch.setattr("bearscan.agents.orchestrator.run_web_checks", mapped_site)
    toolbox = Toolbox(which=lambda name: name, runner=ScriptedRunner(exposed_admin))
    monkeypatch.setattr("bearscan.agents.orchestrator.URL_ADAPTERS", ())
    return run_agent_scan(SITE, FakeProvider(plan), SilentObserver(), AgentLimits(rounds=1), toolbox)


def test_should_add_agent_findings_to_the_run_when_a_planned_check_finds_something(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = scan_with(lambda _: LLMResponse(data={"checks": [{"tool": "nuclei", "page": 2}]}), monkeypatch)

    assert [finding.location.path for finding in run.findings] == [f"{SITE}/admin/.git/config"]
    assert run.coverage == "complete"


def test_should_mark_the_run_partial_when_the_model_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(_: StructuredRequest) -> LLMResponse:
        raise LLMUnavailableError("claude not found")

    run = scan_with(unavailable, monkeypatch)

    assert run.coverage == "partial"
    assert run.tools[-1].detail == "claude not found"
