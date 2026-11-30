import pytest
from typer.testing import CliRunner

from bearscan.cli import model_command
from bearscan.cli.model_command import build_serve_argv, model_app
from bearscan.llm.models import DEFAULT_ALIAS, KNOWN_MODELS, UnknownModelError, resolve_model

runner = CliRunner()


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


def test_should_build_llama_server_argv_with_hf_ref_and_binding() -> None:
    spec = resolve_model("qwen-coder")

    argv = build_serve_argv("/opt/llama-server", spec, "127.0.0.1", 8080, 8192, 256)

    assert argv == [
        "/opt/llama-server",
        "-hf",
        "unsloth/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M",
        "--host",
        "127.0.0.1",
        "--port",
        "8080",
        "--ctx-size",
        "8192",
        "--ubatch-size",
        "256",
        "-fa",
        "on",
    ]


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
