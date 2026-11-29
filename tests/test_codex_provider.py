import json
import subprocess
from collections.abc import Mapping
from pathlib import Path

import pytest

from bearscan.llm.base import StructuredRequest
from bearscan.llm.codex import CodexProvider
from bearscan.llm.errors import LLMResponseError, LLMUnavailableError
from bearscan.llm.factory import ProviderName, ProviderSettings, build_provider

SCHEMA = {"type": "object", "properties": {"reviews": {"type": "array"}}}
REQUEST = StructuredRequest(system="You review findings.", prompt="the prompt", json_schema=SCHEMA)


class CodexRunner:
    def __init__(self, answer: str | None, returncode: int = 0, stderr: str = "") -> None:
        self.answer, self.returncode, self.stderr = answer, returncode, stderr
        self.argv: list[str] = []
        self.stdin = ""
        self.cwd = Path()
        self.schema: object = None

    def __call__(
        self, argv: list[str], stdin_text: str, cwd: Path, env: Mapping[str, str], timeout_s: float
    ) -> "subprocess.CompletedProcess[str]":
        self.argv, self.stdin, self.cwd = argv, stdin_text, cwd
        self.schema = json.loads(Path(argv[argv.index("--output-schema") + 1]).read_text(encoding="utf-8"))
        self.cwd_was_empty = not any(cwd.iterdir())
        if self.answer is not None:
            Path(argv[argv.index("--output-last-message") + 1]).write_text(self.answer, encoding="utf-8")
        return subprocess.CompletedProcess(argv, self.returncode, "", self.stderr)


def provider_with(runner: CodexRunner, model: str | None = None) -> CodexProvider:
    return CodexProvider(model=model, runner=runner, which=lambda _: "/usr/local/bin/codex")


def test_should_return_final_answer_when_codex_succeeds() -> None:
    runner = CodexRunner(json.dumps({"reviews": []}))

    response = provider_with(runner).complete_json(REQUEST)

    assert response.data == {"reviews": []}
    assert response.cost_usd is None
    assert runner.schema == SCHEMA
    assert runner.stdin == "You review findings.\n\nthe prompt"


def test_should_run_codex_read_only_without_tools_when_invoked() -> None:
    runner = CodexRunner(json.dumps({"reviews": []}))

    provider_with(runner).complete_json(REQUEST)

    argv = runner.argv
    assert argv[1] == "exec"
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    assert {"--ephemeral", "--skip-git-repo-check"} <= set(argv)
    assert {"features.shell_tool=false", 'web_search="disabled"'} <= set(argv)
    assert argv[-1] == "-"
    assert runner.cwd_was_empty


def test_should_pass_model_flag_when_model_is_given() -> None:
    runner = CodexRunner(json.dumps({"reviews": []}))

    provider_with(runner, model="gpt-5-codex").complete_json(REQUEST)

    assert runner.argv[runner.argv.index("--model") + 1] == "gpt-5-codex"


def test_should_raise_unavailable_when_codex_is_not_installed() -> None:
    provider = CodexProvider(runner=CodexRunner(None), which=lambda _: None)

    with pytest.raises(LLMUnavailableError, match="npm install -g @openai/codex"):
        provider.complete_json(REQUEST)


def test_should_raise_response_error_when_codex_exits_with_failure() -> None:
    runner = CodexRunner(None, returncode=1, stderr="Not logged in. Run codex login.")

    with pytest.raises(LLMResponseError, match="codex login"):
        provider_with(runner).complete_json(REQUEST)


def test_should_raise_response_error_when_answer_is_not_json() -> None:
    runner = CodexRunner("I could not review these findings.")

    with pytest.raises(LLMResponseError, match="JSON"):
        provider_with(runner).complete_json(REQUEST)


def test_should_build_codex_provider_by_name() -> None:
    assert build_provider(ProviderSettings(name=ProviderName.CODEX)).name == "codex"
