import json
import subprocess
from pathlib import Path

from support import (
    AWS_KEY,
    NO_TOOLS,
    OSV_REPORT,
    FakeProvider,
    ScriptedRunner,
    completed,
    no_web_checks,
    write_tree,
)

from bearscan.adapters.execution import Toolbox
from bearscan.agents.orchestrator import (
    NO_URL_TOOLS_NOTE,
    AuditOptions,
    local_profile,
    run_code_audit,
    run_url_audit,
)
from bearscan.llm.base import LLMResponse, StructuredRequest
from bearscan.llm.errors import LLMContextError, LLMUnavailableError


class RecordingObserver:
    def __init__(self) -> None:
        self.stages: list[str] = []
        self.warnings: list[str] = []

    def stage(self, message: str) -> None:
        self.stages.append(message)

    def review_progress(self, done: int, total: int) -> None:
        self.stages.append(f"{done}/{total}")

    def warning(self, message: str) -> None:
        self.warnings.append(message)


def test_should_return_unreviewed_run_when_no_provider_is_given(tmp_path: Path) -> None:
    write_tree(tmp_path, {"app.py": "subprocess.run(cmd, shell=True)\n"})

    run = run_code_audit(AuditOptions(root=tmp_path, provider=None, toolbox=NO_TOOLS), RecordingObserver())

    assert [f.rule_id for f in run.findings] == ["py.subprocess-shell"]
    assert run.reviewer is None
    assert run.coverage == "complete"
    assert run.started_at.tzinfo is not None


def test_should_warn_and_keep_findings_when_reviewer_is_unavailable(tmp_path: Path) -> None:
    write_tree(tmp_path, {"app.py": "eval(data)\n"})

    def unavailable(_: StructuredRequest) -> LLMResponse:
        raise LLMUnavailableError("claude not found")

    observer = RecordingObserver()
    options = AuditOptions(root=tmp_path, provider=FakeProvider(unavailable), toolbox=NO_TOOLS)

    run = run_code_audit(options, observer)

    assert len(run.findings) == 1
    assert run.reviewer is None
    assert observer.warnings == ["Review skipped: claude not found"]
    assert "Review skipped: claude not found" in run.notes


def only(tool: str) -> "Toolbox":
    return Toolbox(which=lambda name: f"/usr/bin/{name}" if name == tool else None)


def test_should_merge_history_secret_with_native_finding_when_both_report_it(tmp_path: Path) -> None:
    write_tree(tmp_path, {"config.js": f'const key = "{AWS_KEY}";\n'})
    (tmp_path / ".git").mkdir()
    leaks = [
        {
            "RuleID": "aws-access-token",
            "File": "config.js",
            "StartLine": 4,
            "Secret": AWS_KEY,
            "Match": AWS_KEY,
        },
        {"RuleID": "generic-api-key", "File": "old.env", "StartLine": 1, "Secret": "q8Zr2LxV9mTn4KpW7sYb"},
    ]

    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        Path(argv[argv.index("--report-path") + 1]).write_text(json.dumps(leaks), encoding="utf-8")
        return completed()

    toolbox = Toolbox(which=only("gitleaks").which, runner=ScriptedRunner(respond))

    run = run_code_audit(AuditOptions(root=tmp_path, provider=None, toolbox=toolbox), RecordingObserver())

    assert [f.rule_id for f in run.findings] == ["secrets.aws-access-key-id", "gitleaks.generic-api-key"]
    assert {status.name: status.state for status in run.tools}["gitleaks"] == "ran"


def test_should_keep_dependency_findings_out_of_llm_review_when_auditing(tmp_path: Path) -> None:
    write_tree(tmp_path, {"app.py": "eval(data)\n"})
    provider = FakeProvider(lambda _: LLMResponse(data={"reviews": []}))
    runner = ScriptedRunner(lambda _: completed(stdout=OSV_REPORT, returncode=1))
    toolbox = Toolbox(which=only("osv-scanner").which, runner=runner)

    run = run_code_audit(AuditOptions(root=tmp_path, provider=provider, toolbox=toolbox), RecordingObserver())

    assert sum(f.category == "dependencies" for f in run.findings) == 2
    assert all("lodash" not in request.prompt for request in provider.requests)


def test_should_report_partial_url_run_with_note_when_no_url_tool_is_installed() -> None:
    run = run_url_audit(
        "https://staging.example.com", RecordingObserver(), NO_TOOLS, web_checks=no_web_checks
    )

    assert (run.kind, run.coverage, run.findings) == ("url", "partial", ())
    assert [status.state for status in run.tools] == ["missing"] * 5
    assert NO_URL_TOOLS_NOTE in run.notes


def test_should_drop_semgrep_duplicate_when_builtin_rule_flags_the_same_line(tmp_path: Path) -> None:
    write_tree(tmp_path, {"tool.py": "subprocess.call(cmd, shell=True)\nos.system(cmd)\n"})
    results = [
        {
            "check_id": f"python.{name}",
            "path": "tool.py",
            "start": {"line": line},
            "extra": {"metadata": meta},
        }
        for name, line, meta in [
            ("subprocess-shell-true", 1, {"category": "security", "cwe": ["CWE-78: OS Command Injection"]}),
            ("tainted-sql", 2, {"category": "security", "cwe": ["CWE-89: SQL Injection"]}),
        ]
    ]
    runner = ScriptedRunner(lambda _: completed(stdout=json.dumps({"results": results})))
    toolbox = Toolbox(which=only("semgrep").which, runner=runner)

    run = run_code_audit(AuditOptions(root=tmp_path, provider=None, toolbox=toolbox), RecordingObserver())

    assert sorted(f.rule_id for f in run.findings) == [
        "py.os-command",
        "py.subprocess-shell",
        "semgrep.python.tainted-sql",
    ]


def test_should_record_the_review_error_when_the_context_runs_out(tmp_path: Path) -> None:
    write_tree(tmp_path, {"app.py": "subprocess.run(cmd, shell=True)\n"})

    def overflow(_: StructuredRequest) -> LLMResponse:
        raise LLMContextError("llama.cpp ran out of context: request (9355 tokens) exceeds 8192.")

    observer = RecordingObserver()
    run = run_code_audit(
        AuditOptions(root=tmp_path, provider=FakeProvider(overflow), toolbox=NO_TOOLS), observer
    )

    assert run.reviewer is None
    assert run.review_error == "llama.cpp ran out of context: request (9355 tokens) exceeds 8192."
    assert observer.warnings == [f"Review skipped: {run.review_error}"]


def test_should_size_the_local_profile_from_the_server_context() -> None:
    sized = local_profile(32_768)

    assert (sized.batch_size, sized.workers) == (5, 1)
    assert sized.max_prompt_chars == (32_768 - 8_192) * 3
    assert local_profile(None).max_prompt_chars is None


def test_should_send_findings_in_small_batches_with_a_local_profile(tmp_path: Path) -> None:
    write_tree(tmp_path, {"app.py": "".join(f"eval(code_{n})\n" for n in range(7))})
    provider = FakeProvider(lambda _: LLMResponse(data={"reviews": []}), name="llama")

    run_code_audit(
        AuditOptions(root=tmp_path, provider=provider, toolbox=NO_TOOLS, profile=local_profile(None)),
        RecordingObserver(),
    )

    assert len(provider.requests) == 2
