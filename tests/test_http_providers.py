import json

import httpx
import pytest

from bearscan.llm.base import StructuredRequest
from bearscan.llm.errors import LLMConfigError, LLMResponseError, LLMUnavailableError
from bearscan.llm.factory import ProviderName, ProviderSettings, build_provider
from bearscan.llm.ollama import OllamaProvider
from bearscan.llm.openai_compat import OpenAICompatibleProvider

SCHEMA = {"type": "object", "properties": {"reviews": {"type": "array"}}}
REQUEST = StructuredRequest(system="sys", prompt="prompt", json_schema=SCHEMA)


def test_should_send_schema_as_format_when_calling_ollama() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"message": {"content": json.dumps({"reviews": []})}})

    provider = OllamaProvider(model="llama3.1", transport=httpx.MockTransport(handler))

    response = provider.complete_json(REQUEST)

    body = json.loads(seen[0].content)
    assert seen[0].url.path == "/api/chat"
    assert body["format"] == SCHEMA
    assert body["model"] == "llama3.1"
    assert response.data == {"reviews": []}


def test_should_hint_ollama_pull_when_model_is_missing() -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(404, json={"error": "model not found"}))

    with pytest.raises(LLMUnavailableError, match=r"ollama pull qwen2\.5-coder"):
        OllamaProvider(transport=transport).complete_json(REQUEST)


def test_should_raise_unavailable_when_ollama_is_not_running() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(LLMUnavailableError, match="ollama serve"):
        OllamaProvider(transport=httpx.MockTransport(handler)).complete_json(REQUEST)


def test_should_send_bearer_key_and_parse_fenced_json_when_calling_litellm() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        content = '```json\n{"reviews": []}\n```'
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    provider = OpenAICompatibleProvider(
        model="ollama/llama3.1", api_key="local-key", transport=httpx.MockTransport(handler)
    )

    response = provider.complete_json(REQUEST)

    assert seen[0].url.path == "/v1/chat/completions"
    assert seen[0].headers["Authorization"] == "Bearer local-key"
    assert json.loads(seen[0].content)["response_format"]["json_schema"]["schema"] == SCHEMA
    assert response.data == {"reviews": []}


def test_should_raise_response_error_when_litellm_returns_server_error() -> None:
    transport = httpx.MockTransport(lambda _: httpx.Response(500, text="upstream failed"))

    with pytest.raises(LLMResponseError, match="HTTP 500"):
        OpenAICompatibleProvider(model="m", transport=transport).complete_json(REQUEST)


def test_should_require_model_when_building_litellm_provider() -> None:
    with pytest.raises(LLMConfigError, match="--model"):
        build_provider(ProviderSettings(name=ProviderName.LITELLM))


def test_should_build_claude_code_provider_by_name() -> None:
    assert build_provider(ProviderSettings(name=ProviderName.CLAUDE_CODE)).name == "claude-code"
