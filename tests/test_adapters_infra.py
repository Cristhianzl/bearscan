import json
import re
import subprocess
from pathlib import Path

import pytest
from support import ScriptedRunner, completed, tool_context

from bearscan.adapters.nuclei import READ_ONLY_METHODS, parse_nuclei_report, run_nuclei
from bearscan.adapters.trivy import parse_trivy_report, run_trivy
from bearscan.core.severity import Severity

TRIVY_REPORT = json.dumps(
    {
        "SchemaVersion": 2,
        "Results": [
            {"Target": "backend/uv.lock", "Class": "lang-pkgs", "Misconfigurations": None},
            {
                "Target": "infra/grafana/alloy/Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DS-0002",
                        "Title": "Image user should not be 'root'",
                        "Message": "Specify at least 1 USER command in Dockerfile with non-root user",
                        "Resolution": "Add 'USER <non root user name>' line to the Dockerfile",
                        "Severity": "HIGH",
                        "PrimaryURL": "https://avd.aquasec.com/misconfig/ds-0002",
                        "Status": "FAIL",
                        "CauseMetadata": {"StartLine": 0},
                    },
                    {"ID": "DS-0026", "Title": "No HEALTHCHECK defined", "Severity": "LOW", "Status": "PASS"},
                    {
                        "ID": "DS-0001",
                        "Title": "':latest' tag used",
                        "Message": "Specify a tag in the 'FROM' statement for image 'ghcr.io/astral-sh/uv'",
                        "Resolution": "Add a tag to the image in the 'FROM' statement",
                        "Severity": "MEDIUM",
                        "Status": "FAIL",
                        "CauseMetadata": {"StartLine": 14},
                    },
                ],
            },
        ],
    }
)

NUCLEI_REPORT = "\n".join(
    json.dumps(row)
    for row in [
        {
            "template-id": "generic-env",
            "matched-at": "http://127.0.0.1:8088/.env",
            "info": {
                "name": "Generic Env File Disclosure",
                "severity": "high",
                "classification": {"cwe-id": ["cwe-552"]},
            },
            "response": "HTTP/1.1 200 OK\r\n\r\nDB_PASSWORD=fixture-password-123",
        },
        {
            "template-id": "laravel-env",
            "matched-at": "http://127.0.0.1:8088/.env",
            "info": {"name": "Laravel Env Disclosure", "severity": "high"},
        },
        {
            "template-id": "git-config",
            "matched-at": "http://127.0.0.1:8088/.git/config",
            "info": {
                "name": "Git Configuration - Detect",
                "severity": "medium",
                "remediation": "Block /.git.",
            },
        },
    ]
)


def test_should_report_failed_checks_only_when_parsing_trivy(tmp_path: Path) -> None:
    findings = {f.rule_id: f for f in parse_trivy_report(TRIVY_REPORT, tmp_path, None)}

    root_user = findings["trivy.ds-0002"]
    assert set(findings) == {"trivy.ds-0002", "trivy.ds-0001"}
    assert (root_user.severity, root_user.cwe, root_user.owasp) == (Severity.HIGH, "CWE-250", "A02:2025")
    assert root_user.location.line == 1
    assert findings["trivy.ds-0001"].owasp == "A03:2025"
    assert "avd.aquasec.com" in root_user.remediation


def test_should_run_trivy_misconfiguration_scan_from_the_repository(tmp_path: Path) -> None:
    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        Path(argv[argv.index("--output") + 1]).write_text(TRIVY_REPORT, encoding="utf-8")
        return completed()

    runner = ScriptedRunner(respond)

    outcome = run_trivy(tool_context(str(tmp_path), runner, tmp_path / "work"))

    argv, cwd = runner.calls[0]
    assert argv[1:4] == ["fs", "--scanners", "misconfig"]
    assert cwd == tmp_path
    assert len(outcome.findings) == 2


def test_should_merge_templates_that_match_one_url_when_parsing_nuclei() -> None:
    findings = {f.location.path: f for f in parse_nuclei_report(NUCLEI_REPORT)}

    env = findings["http://127.0.0.1:8088/.env"]
    assert len(findings) == 2
    assert env.related_rules == ("nuclei.laravel-env",)
    assert (env.severity, env.cwe) == (Severity.HIGH, "CWE-552")
    assert "fixture-password" not in json.dumps(env.model_dump())
    assert findings["http://127.0.0.1:8088/.git/config"].remediation == "Block /.git."


def test_should_run_nuclei_with_safe_tags_and_no_interactsh(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed())

    outcome = run_nuclei(tool_context("http://127.0.0.1:8088/", runner, tmp_path / "work"))

    argv = runner.calls[0][0]
    assert "-ni" in argv
    assert "intrusive" in argv[argv.index("-etags") + 1]
    assert outcome.findings == ()


def test_should_exclude_exploit_template_classes_from_nuclei(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed())

    run_nuclei(tool_context("http://127.0.0.1:8088/", runner, tmp_path / "work"))

    argv = runner.calls[0][0]
    excluded = set(argv[argv.index("-etags") + 1].split(","))
    assert {"cve", "rce", "lfi", "traversal", "sqli", "xss", "ssrf"} <= excluded


def test_should_keep_nuclei_to_read_requests_on_the_target(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed())

    run_nuclei(tool_context("http://127.0.0.1:8088/", runner, tmp_path / "work"))

    argv = runner.calls[0][0]
    assert argv[argv.index("-tc") + 1] == f"regex('{READ_ONLY_METHODS}', http_method)"
    assert argv[argv.index("-et") + 1] == "http/exposures/tokens/"


@pytest.mark.parametrize(
    ("methods", "allowed"),
    [("[GET]", True), ("[GET HEAD]", True), ("[GET POST]", False), ("[DELETE]", False), ("[]", False)],
)
def test_should_accept_only_read_methods_when_choosing_nuclei_templates(methods: str, allowed: bool) -> None:
    assert (re.search(READ_ONLY_METHODS, methods) is not None) is allowed


def test_should_download_templates_once_when_nuclei_has_none(tmp_path: Path) -> None:
    replies = iter(
        [
            completed(returncode=1, stderr="[FTL] Could not run nuclei: no templates provided for scan"),
            completed(),
            completed(),
        ]
    )
    runner = ScriptedRunner(lambda _: next(replies))

    outcome = run_nuclei(tool_context("http://127.0.0.1:8088/", runner, tmp_path / "work"))

    assert runner.calls[1][0][1:] == ["-update-templates", "-silent"]
    assert len(runner.calls) == 3
    assert outcome.notes == ("nuclei templates were downloaded on this first run.",)


def test_should_skip_dependency_folders_and_bound_trivy_time(tmp_path: Path) -> None:
    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        Path(argv[argv.index("--output") + 1]).write_text(TRIVY_REPORT, encoding="utf-8")
        return completed()

    runner = ScriptedRunner(respond)

    run_trivy(tool_context(str(tmp_path), runner, tmp_path / "work"))

    argv = runner.calls[0][0]
    skipped = [argv[i + 1] for i, arg in enumerate(argv) if arg == "--skip-dirs"]
    assert {"**/node_modules", "**/.venv", "**/.git"} <= set(skipped)
    assert argv[argv.index("--timeout") + 1] == "14m"
