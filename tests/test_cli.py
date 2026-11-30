import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from rich.console import Console
from support import no_web_checks, write_tree
from typer.testing import CliRunner

from bearscan.agents.orchestrator import CallProfile
from bearscan.cli import audits
from bearscan.cli.app import app
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.run import ScanRun
from bearscan.core.severity import Severity
from bearscan.llm.factory import ProviderName, ProviderSettings
from bearscan.report.terminal import build_summary, format_location
from bearscan.report.theme import THEME

WIDE_TERMINAL = {"COLUMNS": "200", "NO_COLOR": "1"}


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr("bearscan.core.store.default_runs_dir", lambda: tmp_path / "runs")
    monkeypatch.setenv("PATH", str(tmp_path / "no-tools"))
    return write_tree(tmp_path / "repo", {"app.py": "subprocess.run(cmd, shell=True)\n"})


def test_should_print_json_and_save_run_when_json_flag_is_set(repo: Path, tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["scan", "--path", str(repo), "--no-review", "--json"])

    assert result.exit_code == 0, result.output
    run = json.loads(result.stdout)
    assert run["findings"][0]["rule_id"] == "py.subprocess-shell"
    assert len(list((tmp_path / "runs").glob("*.json"))) == 1


def test_should_render_terminal_report_when_json_flag_is_not_set(repo: Path) -> None:
    result = CliRunner().invoke(app, ["scan", "--path", str(repo), "--no-review"], env=WIDE_TERMINAL)

    assert result.exit_code == 0, result.output
    assert "bearscan" in result.stdout
    assert "subprocess call with shell=True" in result.stdout
    assert "app.py:1" in result.stdout


def test_should_exit_with_usage_error_when_litellm_has_no_model(repo: Path) -> None:
    result = CliRunner().invoke(app, ["scan", "--path", str(repo), "--llm", "litellm"], env=WIDE_TERMINAL)

    assert result.exit_code == 2
    assert "--model" in result.output


def test_should_reject_path_when_directory_does_not_exist(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["scan", "--path", str(tmp_path / "missing"), "--no-review"])

    assert result.exit_code != 0


@pytest.mark.parametrize(
    "args", [["--path", ".", "--url", "https://staging.example.com"], ["--url", "ftp://staging"]]
)
def test_should_exit_with_usage_error_when_target_options_are_invalid(repo: Path, args: list[str]) -> None:
    result = CliRunner().invoke(app, ["scan", *args], env=WIDE_TERMINAL)

    assert result.exit_code == 2


def test_should_reject_serve_without_llama_backend(repo: Path) -> None:
    result = CliRunner().invoke(app, ["scan", "--path", str(repo), "--serve"], env=WIDE_TERMINAL)

    assert result.exit_code == 2
    assert "--serve only works with --llm llama" in result.output


def test_should_reject_serve_without_reviewer(repo: Path) -> None:
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--llm", "llama", "--serve", "--no-review"], env=WIDE_TERMINAL
    )

    assert result.exit_code == 2
    assert "--serve needs the reviewer" in result.output


def test_should_scan_current_directory_when_no_target_is_given(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo)

    result = CliRunner().invoke(app, ["scan", "--no-review", "--json"])

    assert result.exit_code == 0, result.output
    run = json.loads(result.stdout)
    assert run["target"] == str(repo.resolve())
    assert run["findings"][0]["rule_id"] == "py.subprocess-shell"


def test_should_list_missing_url_tools_when_none_is_installed(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bearscan.agents.orchestrator.run_web_checks", no_web_checks)

    result = CliRunner().invoke(app, ["scan", "--url", "https://staging.example.com"], env=WIDE_TERMINAL)

    assert result.exit_code == 0, result.output
    assert "testssl.sh: not installed" in result.stdout
    assert "No external URL tool ran" in result.stdout


def test_should_show_url_without_line_number_when_reporting_web_findings() -> None:
    finding = Finding(
        id="1",
        rule_id="whatweb.header-httpserver",
        title="HTTPServer header discloses nginx/1.18.0",
        category="web",
        severity=Severity.LOW,
        cwe="CWE-497",
        owasp="A02:2025",
        location=Location(path="https://staging.example.com/", line=1, column=1),
        evidence=Evidence(snippet="nginx/1.18.0", context_start=1, context=("nginx/1.18.0",)),
        remediation="Trim the Server header.",
    )

    assert format_location(finding) == "https://staging.example.com/"


def _summary_text(run: ScanRun) -> str:
    console = Console(theme=THEME, record=True, width=200, color_system=None)
    console.print(build_summary(run, []))
    return console.export_text()


def _run(**overrides: object) -> ScanRun:
    now = datetime.now(UTC)
    values: dict[str, object] = {
        "run_id": "20261130T000000Z-abc123",
        "tool_version": "0",
        "target": "/repo",
        "started_at": now,
        "finished_at": now,
        "files_scanned": 1,
        "files_skipped": 0,
        "coverage": "complete",
        "findings": (),
        "reviewer": "llama",
        "reviewed": 0,
        "review_cost_usd": None,
        "notes": (),
    }
    values.update(overrides)
    return ScanRun.model_validate(values)


def test_should_show_the_review_failure_in_the_summary_when_review_failed() -> None:
    text = _summary_text(_run(review_error="all 3 review batches failed, see the notes"))

    assert "Review    failed: all 3 review batches failed, see the notes" in text
    assert "triaged by" not in text


def test_should_warn_before_scanning_when_llama_context_is_too_small(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audits, "server_context", lambda _url: 8192)
    console = Console(theme=THEME, record=True, width=300, color_system=None)

    profile = audits._call_profile(console, ProviderSettings(name=ProviderName.LLAMA))

    assert "llama.cpp gives each request 8192 tokens of context" in console.export_text()
    assert (profile.batch_size, profile.workers) == (5, 1)


def test_should_keep_the_default_profile_for_cloud_reviewers() -> None:
    console = Console(theme=THEME, record=True, width=300, color_system=None)

    profile = audits._call_profile(console, ProviderSettings(name=ProviderName.CLAUDE_CODE))

    assert profile == CallProfile()
    assert console.export_text() == ""
