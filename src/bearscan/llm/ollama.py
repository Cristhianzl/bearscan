import httpx

from bearscan.llm.base import JsonObject, LLMResponse, StructuredRequest
from bearscan.llm.errors import LLMResponseError
from bearscan.llm.http_client import post_json
from bearscan.llm.json_extract import extract_json_object

PROVIDER_NAME = "ollama"
DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5-coder"
DEFAULT_TIMEOUT_S = 600.0


class OllamaProvider:
    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._model = model or DEFAULT_MODEL
        self._base_url = base_url or DEFAULT_BASE_URL
        self._timeout_s = timeout_s
        self._transport = transport

    @property
    def name(self) -> str:
        return PROVIDER_NAME

    def complete_json(self, request: StructuredRequest) -> LLMResponse:
        body: JsonObject = {
            "model": self._model,
            "stream": False,
            "format": request.json_schema,
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.prompt},
            ],
        }
        payload = post_json(
            base_url=self._base_url,
            path="/api/chat",
            body=body,
            headers={},
            timeout_s=self._timeout_s,
            service="Ollama",
            hint=f"Start it with `ollama serve` and pull the model with `ollama pull {self._model}`.",
            transport=self._transport,
        )
        message = payload.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        data = extract_json_object(content) if isinstance(content, str) else None
        if data is None:
            raise LLMResponseError("Ollama answered without a JSON object.")
        return LLMResponse(data=data)
