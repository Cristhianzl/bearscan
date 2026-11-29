import json
import subprocess
from pathlib import Path

import pytest
from support import AWS_KEY, ScriptedRunner, completed, tool_context

from bearscan.adapters.errors import ToolError, ToolSkippedError
from bearscan.adapters.gitleaks import parse_gitleaks_report, run_gitleaks
from bearscan.adapters.secrets import mask_excerpt
from bearscan.adapters.trufflehog import parse_trufflehog_output, run_trufflehog
from bearscan.checks.engine import scan_text
from bearscan.checks.rules import load_rules
from bearscan.core.redaction import mask_secret

COMMIT = "47faa059ac16d5be512540c93a54cf7749810358"


def gitleaks_report(**overrides: object) -> str:
    leak: dict[str, object] = {
        "RuleID": "aws-access-token",
        "Description": "Identified a pattern that may indicate AWS credentials.",
        "File": "config.js",
        "StartLine": 1,
        "StartColumn": 12,
        "Match": f'key = "{AWS_KEY}"',
        "Secret": AWS_KEY,
        "Commit": COMMIT,
        "Entropy": 4.2,
    }
    leak.update(overrides)
    return json.dumps([leak])


def trufflehog_line(commit: str = COMMIT) -> str:
    return json.dumps(
        {
            "SourceMetadata": {
                "Data": {"Git": {"commit": commit, "file": "config.js", "line": 3, "email": "x"}}
            },
            "DetectorName": "AWS",
            "Raw": AWS_KEY,
            "Verified": False,
        }
    )


def git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    return repo


def test_should_mask_secret_and_show_commit_when_parsing_gitleaks_report() -> None:
    [finding] = parse_gitleaks_report(gitleaks_report())

    assert finding.rule_id == "gitleaks.aws-access-token"
    assert finding.title == "Secret in git history: aws-access-token"
    assert AWS_KEY not in finding.evidence.snippet
    assert finding.evidence.snippet == 'commit 47faa059: key = "AKIA...[redacted:20]"'


def test_should_share_id_with_native_finding_when_secret_and_path_match() -> None:
    native = next(iter(scan_text(f'const key = "{AWS_KEY}";\n', "config.js", load_rules())))

    [finding] = parse_gitleaks_report(gitleaks_report(StartLine=9))

    assert finding.id == native.id


def test_should_mask_whole_excerpt_when_secret_is_not_inside_it() -> None:
    assert mask_excerpt("token=abcdef123456", "zzz") == mask_secret("token=abcdef123456")


def test_should_raise_tool_error_when_gitleaks_report_is_not_json() -> None:
    with pytest.raises(ToolError, match="gitleaks"):
        parse_gitleaks_report("not json")


def test_should_skip_history_scan_when_target_is_not_a_git_repository(tmp_path: Path) -> None:
    context = tool_context(str(tmp_path), ScriptedRunner(lambda _: completed()), tmp_path / "work")

    with pytest.raises(ToolSkippedError, match="git repository"):
        run_gitleaks(context)


def test_should_scan_git_history_when_target_is_a_repository(tmp_path: Path) -> None:
    repo = git_repo(tmp_path)

    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        Path(argv[argv.index("--report-path") + 1]).write_text(gitleaks_report(), encoding="utf-8")
        return completed()

    runner = ScriptedRunner(respond)

    outcome = run_gitleaks(tool_context(str(repo), runner, tmp_path / "work"))

    argv = runner.calls[0][0]
    assert argv[1] == "git"
    assert argv[-1] == str(repo)
    assert len(outcome.findings) == 1


def test_should_raise_tool_error_when_gitleaks_exits_with_failure(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed(returncode=1, stderr="fatal: detected dubious ownership"))

    with pytest.raises(ToolError, match="dubious ownership"):
        run_gitleaks(tool_context(str(git_repo(tmp_path)), runner, tmp_path / "work"))


def test_should_read_git_location_and_ignore_log_lines_when_parsing_trufflehog() -> None:
    output = '{"level":"info-0","msg":"running source"}\n' + trufflehog_line() + "\n"

    [finding] = parse_trufflehog_output(output)

    assert finding.rule_id == "trufflehog.aws"
    assert finding.location.path == "config.js"
    assert finding.location.line == 3
    assert AWS_KEY not in finding.evidence.snippet


def test_should_disable_secret_verification_when_running_trufflehog(tmp_path: Path) -> None:
    repo = git_repo(tmp_path)
    runner = ScriptedRunner(lambda _: completed(stdout=trufflehog_line()))

    outcome = run_trufflehog(tool_context(str(repo), runner, tmp_path / "work"))

    argv = runner.calls[0][0]
    assert argv[1:3] == ["git", repo.resolve().as_uri()]
    assert {"--json", "--no-verification", "--no-update"} <= set(argv)
    assert len(outcome.findings) == 1
