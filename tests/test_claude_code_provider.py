import json
import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest

from bearscan.llm.base import StructuredRequest
from bearscan.llm.claude_code import ClaudeCodeProvider
from bearscan.llm.errors import LLMResponseError, LLMUnavailableError

REQUEST = StructuredRequest(system="sys", prompt="the prompt", json_schema={"type": "object"})


class RecordingRunner:
    def __init__(self, stdout: str, returncode: int = 0, stderr: str = "") -> None:
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr
        self.argv: list[str] = []
        self.stdin = ""
        self.cwd = Path()
        self.env: dict[str, str] = {}

    def __call__(
        self, argv: list[str], stdin_text: str, cwd: Path, env: Mapping[str, str], timeout_s: float
    ) -> "subprocess.CompletedProcess[str]":
        self.argv, self.stdin, self.cwd, self.env = argv, stdin_text, cwd, dict(env)
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, self.stderr)


def success_payload(**extra: object) -> str:
    payload: dict[str, object] = {"type": "result", "subtype": "success", "is_error": False, "result": ""}
    payload.update(extra)
    return json.dumps(payload)


def provider_with(runner: RecordingRunner, model: str | None = None) -> ClaudeCodeProvider:
    return ClaudeCodeProvider(model=model, runner=runner, which=lambda _: "/usr/local/bin/claude")


def test_should_return_structured_output_when_claude_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDECODE", "1")
    runner = RecordingRunner(success_payload(structured_output={"reviews": []}, total_cost_usd=0.02))

    response = provider_with(runner).complete_json(REQUEST)

    assert response.data == {"reviews": []}
    assert response.cost_usd == pytest.approx(0.02)
    assert runner.stdin == "the prompt"
    assert "CLAUDECODE" not in runner.env


def test_should_run_without_tools_or_project_settings_when_invoking_claude() -> None:
    runner = RecordingRunner(success_payload(structured_output={}))

    provider_with(runner).complete_json(REQUEST)

    assert runner.argv[runner.argv.index("--tools") + 1] == ""
    assert {"-p", "--restricted", "--strict-mcp-config", "--no-session-persistence"} <= set(runner.argv)
    assert json.loads(runner.argv[runner.argv.index("--json-schema") + 1]) == {"type": "object"}
    assert runner.cwd != Path.cwd()


def test_should_pass_model_flag_when_model_is_given() -> None:
    runner = RecordingRunner(success_payload(structured_output={}))

    provider_with(runner, model="sonnet").complete_json(REQUEST)

    assert runner.argv[-2:] == ["--model", "sonnet"]


def test_should_parse_result_text_when_structured_output_is_missing() -> None:
    runner = RecordingRunner(success_payload(result='Here it is: {"reviews": []}'))

    assert provider_with(runner).complete_json(REQUEST).data == {"reviews": []}


def test_should_raise_unavailable_when_cli_is_not_installed() -> None:
    provider = ClaudeCodeProvider(runner=RecordingRunner(""), which=lambda _: None)

    with pytest.raises(LLMUnavailableError, match="npm install"):
        provider.complete_json(REQUEST)


def test_should_raise_response_error_when_claude_reports_an_error() -> None:
    runner = RecordingRunner(
        json.dumps({"type": "result", "subtype": "success", "is_error": True, "result": "boom"})
    )

    with pytest.raises(LLMResponseError, match="boom"):
        provider_with(runner).complete_json(REQUEST)


def test_should_raise_response_error_when_stdout_is_not_json() -> None:
    runner = RecordingRunner("not json", returncode=1, stderr="Not logged in")

    with pytest.raises(LLMResponseError, match="Not logged in"):
        provider_with(runner).complete_json(REQUEST)
