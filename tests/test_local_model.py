from pathlib import Path

import httpx
import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from bearscan.cli import model_command
from bearscan.cli.model_command import build_serve_argv, local_llama_server, model_app
from bearscan.llm.models import DEFAULT_ALIAS, KNOWN_MODELS, UnknownModelError, resolve_model

runner = CliRunner()


class _FakeProcess:
    def __init__(self) -> None:
        self.terminated = False

    def poll(self) -> int | None:
        return None

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:  # pragma: no cover - only used if wait times out
        self.terminated = True


def test_should_resolve_known_alias_to_its_spec() -> None:
    spec = resolve_model("cyber-tiel")

    assert spec.repo == "peculiar-ragdoll/Cyber-Tiel-Coder-35B-A3B-GGUF-MTP"
    assert spec.hf_ref == "peculiar-ragdoll/Cyber-Tiel-Coder-35B-A3B-GGUF-MTP:UD-Q4_K_M"


def test_should_keep_default_clean_and_mark_cyber_tiel_uncensored() -> None:
    assert KNOWN_MODELS[DEFAULT_ALIAS].uncensored is False
    assert KNOWN_MODELS["cyber-tiel"].uncensored is True


def test_should_list_known_aliases_when_model_is_unknown() -> None:
    with pytest.raises(UnknownModelError, match="qwen-coder"):
        resolve_model("does-not-exist")


def test_should_build_llama_server_argv_with_one_slot_and_the_model_cache_type() -> None:
    spec = resolve_model("qwen-coder")

    argv = build_serve_argv("/opt/llama-server", spec, "127.0.0.1", 8080, spec.ctx, 256)

    assert argv == [
        "/opt/llama-server",
        "-hf",
        "unsloth/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M",
        "--host",
        "127.0.0.1",
        "--port",
        "8080",
        "--ctx-size",
        "32768",
        "--parallel",
        "1",
        "--ubatch-size",
        "256",
        "-fa",
        "on",
        "--no-mmproj",
        "--cache-type-k",
        "q8_0",
        "--cache-type-v",
        "q8_0",
    ]


def test_should_size_each_catalog_model_for_the_largest_bearscan_prompt() -> None:
    assert KNOWN_MODELS["cyber-tiel"].ctx == 65_536
    assert KNOWN_MODELS["cyber-tiel"].cache_type is None
    assert KNOWN_MODELS["qwen-coder"].ctx == 32_768


def test_should_serve_with_the_model_context_unless_overridden(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(model_command.shutil, "which", lambda _: "/opt/llama-server")
    monkeypatch.setattr(model_command, "run_interactive", lambda argv: calls.append(argv) or 0)

    runner.invoke(model_app, ["serve", "--model", "cyber-tiel"])
    runner.invoke(model_app, ["serve", "--model", "cyber-tiel", "--ctx-size", "16384"])

    assert calls[0][calls[0].index("--ctx-size") + 1] == "65536"
    assert calls[1][calls[1].index("--ctx-size") + 1] == "16384"


def test_should_exit_with_hint_when_llama_server_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_command.shutil, "which", lambda _: None)

    result = runner.invoke(model_app, ["serve"])

    assert result.exit_code == 1
    assert "llama-server not found" in result.output


def test_should_reject_unknown_model_alias_on_serve() -> None:
    result = runner.invoke(model_app, ["serve", "--model", "nope"])

    assert result.exit_code == 2


def test_should_run_llama_server_with_resolved_ref_when_model_is_known(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(model_command.shutil, "which", lambda _: "/opt/llama-server")
    monkeypatch.setattr(model_command, "run_interactive", lambda argv: calls.append(argv) or 0)

    result = runner.invoke(model_app, ["serve", "--model", "cyber-tiel"])

    assert result.exit_code == 0
    assert "-hf" in calls[0]
    assert "peculiar-ragdoll/Cyber-Tiel-Coder-35B-A3B-GGUF-MTP:UD-Q4_K_M" in calls[0]


def test_should_report_server_up_on_ok_and_down_on_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_command.httpx, "get", lambda *a, **k: httpx.Response(200))
    assert model_command._server_is_up("http://localhost:8080/v1") is True

    def _raise(*_a: object, **_k: object) -> httpx.Response:
        raise httpx.ConnectError("refused")

    monkeypatch.setattr(model_command.httpx, "get", _raise)
    assert model_command._server_is_up("http://localhost:8080/v1") is False


def test_should_reuse_running_server_without_spawning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_command, "_server_is_up", lambda _url: True)

    def _fail(*_a: object, **_k: object) -> None:
        raise AssertionError("must not spawn a server when one is already up")

    monkeypatch.setattr(model_command.subprocess, "Popen", _fail)

    with local_llama_server("cyber-tiel", "http://localhost:8080/v1", Console()):
        pass


def test_should_spawn_wait_and_terminate_when_no_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    process = _FakeProcess()
    captured: list[list[str]] = []

    def _popen(argv: list[str], **_k: object) -> _FakeProcess:
        captured.append(argv)
        return process

    monkeypatch.setattr(model_command, "_server_is_up", lambda _url: False)
    monkeypatch.setattr(model_command, "_wait_for_health", lambda _url, _t: True)
    monkeypatch.setattr(model_command.shutil, "which", lambda _: "/opt/llama-server")
    monkeypatch.setattr(model_command, "user_data_dir", lambda *a, **k: str(tmp_path))
    monkeypatch.setattr(model_command.subprocess, "Popen", _popen)

    with local_llama_server("qwen-coder", "http://localhost:8080/v1", Console()):
        assert process.terminated is False

    assert "-fa" in captured[0] and "on" in captured[0]
    assert "unsloth/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M" in captured[0]
    assert process.terminated is True


def test_should_exit_when_health_never_passes(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    process = _FakeProcess()
    monkeypatch.setattr(model_command, "_server_is_up", lambda _url: False)
    monkeypatch.setattr(model_command, "_wait_for_health", lambda _url, _t: False)
    monkeypatch.setattr(model_command.shutil, "which", lambda _: "/opt/llama-server")
    monkeypatch.setattr(model_command, "user_data_dir", lambda *a, **k: str(tmp_path))
    monkeypatch.setattr(model_command.subprocess, "Popen", lambda argv, **k: process)

    with (
        pytest.raises(typer.Exit) as exc,
        local_llama_server("qwen-coder", "http://localhost:8080/v1", Console()),
    ):
        pass

    assert exc.value.exit_code == 1
    assert process.terminated is True


def test_should_exit_when_llama_server_missing_in_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_command, "_server_is_up", lambda _url: False)
    monkeypatch.setattr(model_command.shutil, "which", lambda _: None)

    with (
        pytest.raises(typer.Exit) as exc,
        local_llama_server("qwen-coder", "http://localhost:8080/v1", Console()),
    ):
        pass

    assert exc.value.exit_code == 1


def test_should_exit_when_model_unknown_in_context(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(model_command, "_server_is_up", lambda _url: False)

    with pytest.raises(typer.Exit) as exc, local_llama_server("nope", "http://localhost:8080/v1", Console()):
        pass

    assert exc.value.exit_code == 2
