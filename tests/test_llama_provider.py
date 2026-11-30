import json

import httpx
import pytest

from bearscan.llm.base import StructuredRequest
from bearscan.llm.errors import LLMContextError, LLMResponseError, LLMUnavailableError
from bearscan.llm.factory import ProviderName, ProviderSettings, build_provider
from bearscan.llm.llama import server_context
from bearscan.llm.openai_compat import OpenAICompatibleProvider

SCHEMA = {"type": "object", "properties": {"reviews": {"type": "array"}}}
REQUEST = StructuredRequest(system="sys", prompt="prompt", json_schema=SCHEMA)
LLAMA_KWARGS = {
    "name": "llama",
    "service": "llama.cpp",
    "hint": "Start it with `bearscan model serve`.",
    "default_base_url": "http://localhost:8080/v1",
}


def test_should_post_to_local_llama_server_when_using_llama_provider() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps({"reviews": []})}}]})

    provider = OpenAICompatibleProvider(model="local", transport=httpx.MockTransport(handler), **LLAMA_KWARGS)

    response = provider.complete_json(REQUEST)

    assert seen[0].url.host == "localhost"
    assert seen[0].url.port == 8080
    assert seen[0].url.path == "/v1/chat/completions"
    assert response.data == {"reviews": []}


def test_should_build_llama_provider_with_local_defaults() -> None:
    provider = build_provider(ProviderSettings(name=ProviderName.LLAMA))

    assert provider.name == "llama"


def test_should_hint_bearscan_model_serve_when_llama_server_is_down() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    provider = OpenAICompatibleProvider(model="local", transport=httpx.MockTransport(handler), **LLAMA_KWARGS)

    with pytest.raises(LLMUnavailableError, match="bearscan model serve"):
        provider.complete_json(REQUEST)


def _replying(status: int, body: dict[str, object]) -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(status, json=body))


def test_should_stop_with_a_context_error_when_the_prompt_exceeds_the_window() -> None:
    body = {
        "error": {
            "code": 400,
            "message": (
                "request (15364 tokens) exceeds the available context size (8192 tokens), try increasing it"
            ),
            "type": "exceed_context_size_error",
        }
    }
    provider = OpenAICompatibleProvider(
        model="local",
        transport=_replying(400, body),
        context_hint="Restart with a larger context.",
        **LLAMA_KWARGS,
    )

    with pytest.raises(LLMContextError) as raised:
        provider.complete_json(REQUEST)

    assert isinstance(raised.value, LLMUnavailableError)
    assert str(raised.value) == (
        "llama.cpp ran out of context: request (15364 tokens) exceeds the available context size "
        "(8192 tokens), try increasing it Restart with a larger context."
    )


def test_should_stop_with_a_context_error_when_the_answer_runs_out_of_room() -> None:
    body = {"error": {"code": 500, "message": "Context size has been exceeded.", "type": "server_error"}}
    provider = OpenAICompatibleProvider(model="local", transport=_replying(500, body), **LLAMA_KWARGS)

    with pytest.raises(LLMContextError, match="Context size has been exceeded"):
        provider.complete_json(REQUEST)


def test_should_keep_other_server_errors_as_response_errors() -> None:
    provider = OpenAICompatibleProvider(
        model="local", transport=_replying(500, {"error": {"message": "boom"}}), **LLAMA_KWARGS
    )

    with pytest.raises(LLMResponseError) as raised:
        provider.complete_json(REQUEST)

    assert not isinstance(raised.value, LLMContextError)


def test_should_merge_the_extra_body_into_each_request() -> None:
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps({"reviews": []})}}]})

    extra = {"chat_template_kwargs": {"enable_thinking": False}}
    provider = OpenAICompatibleProvider(
        model="local", transport=httpx.MockTransport(handler), extra_body=extra, **LLAMA_KWARGS
    )

    provider.complete_json(REQUEST)

    assert seen[0]["chat_template_kwargs"] == {"enable_thinking": False}
    assert "response_format" in seen[0]


def test_should_read_the_context_window_from_llama_server_props() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, json={"default_generation_settings": {"n_ctx": 65536}, "total_slots": 1})

    assert server_context("http://localhost:8080/v1", transport=httpx.MockTransport(handler)) == 65536
    assert seen == ["/props"]


def test_should_return_no_context_when_the_server_does_not_say() -> None:
    def refused(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    assert server_context("http://localhost:4000/v1", transport=_replying(404, {"detail": "no"})) is None
    assert server_context("http://localhost:8080/v1", transport=httpx.MockTransport(refused)) is None


def test_should_turn_reasoning_off_when_building_the_llama_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[dict[str, object]] = []

    def fake_post_json(**kwargs: object) -> dict[str, object]:
        sent.append(kwargs["body"])  # type: ignore[arg-type]
        return {"choices": [{"message": {"content": json.dumps({"reviews": []})}}]}

    monkeypatch.setattr("bearscan.llm.openai_compat.post_json", fake_post_json)

    build_provider(ProviderSettings(name=ProviderName.LLAMA)).complete_json(REQUEST)

    assert sent[0]["chat_template_kwargs"] == {"enable_thinking": False}
