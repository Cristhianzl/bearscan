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

PROVIDER_NAME = "claude-code"
DEFAULT_TIMEOUT_S = 600.0
DETAIL_CHARS = 400
INSTALL_HINT = (
    "Claude Code CLI not found on PATH. Install it with `npm install -g @anthropic-ai/claude-code` and run "
    "`claude` once to sign in, or choose another reviewer with --llm ollama or --llm litellm."
)
# Why: these variables bind a child `claude` to the parent Claude Code session; dropping them makes a run
# started from inside Claude Code behave exactly like one started from a plain terminal.
SESSION_ENV_VARS = frozenset(
    {
        "CLAUDECODE",
        "CLAUDE_PID",
        "CLAUDE_CODE_SESSION_ID",
        "CLAUDE_CODE_CHILD_SESSION",
        "CLAUDE_CODE_SESSION_ATTENDED",
        "CLAUDE_CODE_CHILD_NOTES_DIR",
        "CLAUDE_CODE_MESSAGING_SOCKET",
        "CLAUDE_CODE_MESSAGING_TOKEN",
        "CLAUDE_CODE_SSE_PORT",
        "CLAUDE_CODE_ENTRYPOINT",
    }
)


class ClaudeCodeProvider:
    def __init__(
        self,
        model: str | None = None,
        *,
        binary: str = "claude",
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
        env = {key: value for key, value in os.environ.items() if key not in SESSION_ENV_VARS}
        # Why: an empty working dir keeps Claude Code from loading the scanned repo's CLAUDE.md or settings.
        with tempfile.TemporaryDirectory(prefix="bearscan-claude-") as workdir:
            try:
                completed = self._runner(
                    self._argv(executable, request), request.prompt, Path(workdir), env, self._timeout_s
                )
            except subprocess.TimeoutExpired as exc:
                raise LLMResponseError(f"Claude Code did not answer within {self._timeout_s:.0f}s.") from exc
            except OSError as exc:
                raise LLMUnavailableError(f"Could not start Claude Code: {exc}") from exc
        return parse_claude_output(completed)

    def _argv(self, executable: str, request: StructuredRequest) -> list[str]:
        argv = [
            executable,
            "-p",
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(request.json_schema),
            "--system-prompt",
            request.system,
            "--tools",
            "",
            "--restricted",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--no-session-persistence",
        ]
        if self._model:
            argv += ["--model", self._model]
        return argv


def parse_claude_output(completed: "subprocess.CompletedProcess[str]") -> LLMResponse:
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        detail = completed.stderr.strip()[-DETAIL_CHARS:]
        raise LLMResponseError(
            f"Claude Code returned no JSON (exit {completed.returncode}): {detail}"
        ) from exc
    if not isinstance(payload, dict):
        raise LLMResponseError("Claude Code returned an unexpected payload.")
    if payload.get("is_error") or payload.get("subtype") != "success":
        detail = str(payload.get("result") or payload.get("subtype"))[:DETAIL_CHARS]
        raise LLMResponseError(f"Claude Code reported an error: {detail}")
    data = payload.get("structured_output")
    if not isinstance(data, dict):
        result = payload.get("result")
        data = extract_json_object(result) if isinstance(result, str) else None
    if data is None:
        raise LLMResponseError("Claude Code answered without the requested JSON object.")
    cost = payload.get("total_cost_usd")
    return LLMResponse(data=data, cost_usd=float(cost) if isinstance(cost, int | float) else None)
