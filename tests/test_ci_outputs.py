import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from support import AWS_KEY, ScriptedRunner, completed, tool_context, write_tree
from typer.testing import CliRunner

from bearscan.adapters.trufflehog import parse_trufflehog_output, run_trufflehog
from bearscan.agents.container import container_argv
from bearscan.checks.engine import scan_text
from bearscan.checks.rules import load_rules
from bearscan.cli.app import app
from bearscan.core.models import Review
from bearscan.core.run import ScanRun
from bearscan.core.severity import Severity, Verdict
from bearscan.core.store import latest_run, save_run
from bearscan.report.sarif import build_sarif

WIDE = {"COLUMNS": "200", "NO_COLOR": "1"}


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr("bearscan.core.store.default_runs_dir", lambda: tmp_path / "runs")
    monkeypatch.setenv("PATH", str(tmp_path / "no-tools"))
    return write_tree(tmp_path / "repo", {"app.py": "subprocess.run(cmd, shell=True)\nhashlib.md5(data)\n"})


def sample_run(target: str) -> ScanRun:
    findings = list(scan_text("subprocess.run(cmd, shell=True)\n", "app.py", load_rules()))
    dismissed = findings[0].model_copy(
        update={
            "review": Review(
                verdict=Verdict.FALSE_POSITIVE,
                confidence=0.9,
                rationale="constant command",
                counterevidence="",
                fix="",
                reviewer="claude-code",
            )
        }
    )
    now = datetime.now(UTC)
    return ScanRun(
        run_id="20261129T000000Z-aaaaaa",
        tool_version="0.3.0",
        target=target,
        started_at=now,
        finished_at=now,
        files_scanned=1,
        files_skipped=0,
        coverage="complete",
        findings=(dismissed,),
        reviewer="claude-code",
        reviewed=1,
        review_cost_usd=None,
        notes=(),
    )


def test_should_send_secrets_for_verification_only_when_asked(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    runner = ScriptedRunner(lambda _: completed(stdout=""))
    context = tool_context(str(repo), runner, tmp_path / "work")

    run_trufflehog(context)
    run_trufflehog(replace(context, verify_secrets=True))

    assert "--no-verification" in runner.calls[0][0]
    assert "--no-verification" not in runner.calls[1][0]


def test_should_raise_verified_secret_to_critical_when_provider_confirms_it() -> None:
    line = json.dumps(
        {
            "SourceMetadata": {"Data": {"Git": {"commit": "abc", "file": "a.env", "line": 1}}},
            "DetectorName": "AWS",
            "Raw": AWS_KEY,
            "Verified": True,
        }
    )

    [finding] = parse_trufflehog_output(line)

    assert finding.severity is Severity.CRITICAL
    assert finding.title == "Live secret confirmed by its provider: AWS"


def test_should_forward_verify_flag_to_the_container(tmp_path: Path) -> None:
    argv = container_argv("docker", "image", tmp_path, None, ("--verify-secrets",))

    assert argv[-3:] == ["--verify-secrets", "--no-review", "--json"]


def test_should_build_sarif_with_rules_results_and_fingerprints() -> None:
    run = sample_run("/repo").model_copy(
        update={"findings": tuple(scan_text("eval(x)\n", "app.py", load_rules()))}
    )

    sarif = build_sarif(run)

    sarif_run = sarif["runs"][0]  # type: ignore[index]
    rule = sarif_run["tool"]["driver"]["rules"][0]
    result = sarif_run["results"][0]
    assert sarif["version"] == "2.1.0"
    assert rule["id"] == "py.dynamic-code"
    assert rule["properties"]["security-severity"] == "8.0"
    assert "CWE-95" in rule["properties"]["tags"]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert result["partialFingerprints"]["bearscan/v1"] == run.findings[0].id


def test_should_leave_dismissed_findings_out_of_sarif() -> None:
    assert build_sarif(sample_run("/repo"))["runs"][0]["results"] == []  # type: ignore[index]


def test_should_exit_three_and_write_sarif_when_fail_on_threshold_is_met(
    isolated: Path, tmp_path: Path
) -> None:
    sarif = tmp_path / "out.sarif"

    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(isolated), "--no-review", "--fail-on", "high", "--sarif", str(sarif)],
        env=WIDE,
    )

    assert result.exit_code == 3, result.output
    assert json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]


def test_should_exit_zero_when_findings_are_below_the_threshold(isolated: Path) -> None:
    result = CliRunner().invoke(
        app, ["scan", "--path", str(isolated), "--no-review", "--fail-on", "critical"], env=WIDE
    )

    assert result.exit_code == 0, result.output


def test_should_suppress_findings_listed_in_the_ignore_file(isolated: Path, tmp_path: Path) -> None:
    ignore_file = tmp_path / "custom.ignore"
    ignore_file.write_text("rule:py.subprocess-shell\n", encoding="utf-8")

    result = CliRunner().invoke(
        app, ["scan", "--path", str(isolated), "--no-review", "--json", "--ignore-file", str(ignore_file)]
    )

    run = json.loads(result.stdout)
    shell = next(f for f in run["findings"] if f["rule_id"] == "py.subprocess-shell")
    assert shell["suppressed"] is True
    assert "1 findings suppressed by custom.ignore." in run["notes"]


def test_should_record_fingerprints_given_on_the_command_line(isolated: Path) -> None:
    result = CliRunner().invoke(
        app, ["ignore", "0123456789abcdef", "--path", str(isolated), "--reason", "fixture"]
    )

    assert result.exit_code == 0, result.output
    assert "0123456789abcdef  # fixture" in (isolated / ".bearscanignore").read_text(encoding="utf-8")


def test_should_reject_text_that_is_not_a_fingerprint(isolated: Path) -> None:
    result = CliRunner().invoke(app, ["ignore", "not-an-id", "--path", str(isolated)])

    assert result.exit_code == 2


def test_should_record_the_last_runs_dismissed_findings_when_asked(isolated: Path, tmp_path: Path) -> None:
    save_run(sample_run(str(isolated)), tmp_path / "runs")

    result = CliRunner().invoke(app, ["ignore", "--dismissed", "--path", str(isolated), "--yes"], env=WIDE)

    assert result.exit_code == 0, result.output
    text = (isolated / ".bearscanignore").read_text(encoding="utf-8")
    assert "dismissed by claude-code: constant command" in text


def test_should_find_the_newest_run_for_a_target(tmp_path: Path) -> None:
    older = sample_run("/repo")
    newer = older.model_copy(update={"run_id": "20261130T000000Z-bbbbbb"})
    for run in (older, newer, sample_run("/other").model_copy(update={"run_id": "20261201T000000Z-cccccc"})):
        save_run(run, tmp_path)

    found = latest_run("/repo", tmp_path)

    assert found is not None
    assert found.run_id == "20261130T000000Z-bbbbbb"
