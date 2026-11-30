import json

import httpx
import pytest

from bearscan.llm.base import StructuredRequest
from bearscan.llm.errors import LLMUnavailableError
from bearscan.llm.factory import ProviderName, ProviderSettings, build_provider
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
