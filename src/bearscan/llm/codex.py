import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from bearscan.core.process import Runner, run_command
from bearscan.llm.base import LLMResponse, StructuredRequest
from bearscan.llm.errors import LLMResponseError, LLMUnavailableError
from bearscan.llm.json_extract import extract_json_object

PROVIDER_NAME = "codex"
DEFAULT_TIMEOUT_S = 600.0
DETAIL_CHARS = 400
SCHEMA_FILE = "review-schema.json"
ANSWER_FILE = "answer.json"
INSTALL_HINT = (
    "Codex CLI not found on PATH. Install it with `npm install -g @openai/codex` and run `codex login` once, "
    "or choose another reviewer with --llm claude-code, --llm ollama, or --llm litellm."
)
# Why: the reviewer only reads the prompt, so Codex tools are switched off on top of the sandbox.
LOCKDOWN_OVERRIDES = (
    "features.shell_tool=false",
    "features.unified_exec=false",
    'web_search="disabled"',
)


class CodexProvider:
    def __init__(
        self,
        model: str | None = None,
        *,
        binary: str = "codex",
        timeout_s: float = DEFAULT_TIMEOUT_S,
        runner: Runner = run_command,
        which: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._model = model
        self._binary = binary
        self._timeout_s = timeout_s
        self._runner = runner
        self._which = which

    @property
    def name(self) -> str:
        return PROVIDER_NAME

    def complete_json(self, request: StructuredRequest) -> LLMResponse:
        executable = self._which(self._binary)
        if executable is None:
            raise LLMUnavailableError(INSTALL_HINT)
        with tempfile.TemporaryDirectory(prefix="bearscan-codex-") as scratch:
            files = Path(scratch)
            workspace = files / "workspace"
            workspace.mkdir()
            (files / SCHEMA_FILE).write_text(json.dumps(request.json_schema), encoding="utf-8")
            # Why: an empty working dir keeps Codex from loading the scanned repo's AGENTS.md or config.
            completed = self._run(self._argv(executable, files), _combined_prompt(request), workspace)
            return parse_codex_answer(completed, files / ANSWER_FILE)

    def _run(self, argv: list[str], prompt: str, cwd: Path) -> "subprocess.CompletedProcess[str]":
        try:
            return self._runner(argv, prompt, cwd, os.environ, self._timeout_s)
        except subprocess.TimeoutExpired as exc:
            raise LLMResponseError(f"Codex did not answer within {self._timeout_s:.0f}s.") from exc
        except OSError as exc:
            raise LLMUnavailableError(f"Could not start Codex: {exc}") from exc

    def _argv(self, executable: str, files: Path) -> list[str]:
        argv = [
            executable,
            "exec",
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "--ephemeral",
            "--color",
            "never",
            "--output-schema",
            str(files / SCHEMA_FILE),
            "--output-last-message",
            str(files / ANSWER_FILE),
        ]
        for override in LOCKDOWN_OVERRIDES:
            argv += ["-c", override]
        if self._model:
            argv += ["--model", self._model]
        return [*argv, "-"]


def _combined_prompt(request: StructuredRequest) -> str:
    # Why: `codex exec` has no system-prompt flag, so the reviewer instructions lead the prompt.
    return f"{request.system}\n\n{request.prompt}"


def parse_codex_answer(completed: "subprocess.CompletedProcess[str]", answer_path: Path) -> LLMResponse:
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[-DETAIL_CHARS:]
        raise LLMResponseError(f"Codex exited with code {completed.returncode}: {detail}")
    try:
        answer = answer_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LLMResponseError("Codex finished without writing its final answer.") from exc
    data = extract_json_object(answer)
    if data is None:
        raise LLMResponseError("Codex answered without the requested JSON object.")
    return LLMResponse(data=data)
