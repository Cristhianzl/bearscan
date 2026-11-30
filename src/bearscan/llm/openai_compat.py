import httpx

from bearscan.llm.base import JsonObject, LLMResponse, StructuredRequest
from bearscan.llm.errors import LLMResponseError
from bearscan.llm.http_client import post_json
from bearscan.llm.json_extract import extract_json_object

PROVIDER_NAME = "litellm"
DEFAULT_BASE_URL = "http://localhost:4000/v1"
DEFAULT_SERVICE = "LiteLLM"
DEFAULT_HINT = "Start the proxy (`litellm --config config.yaml`) or point --llm-base-url at your endpoint."
DEFAULT_TIMEOUT_S = 600.0
SCHEMA_NAME = "bearscan_review"


class OpenAICompatibleProvider:
    def __init__(
        self,
        model: str,
        base_url: str | None = None,
        api_key: str | None = None,
        *,
        name: str = PROVIDER_NAME,
        service: str = DEFAULT_SERVICE,
        hint: str = DEFAULT_HINT,
        context_hint: str = "",
        default_base_url: str = DEFAULT_BASE_URL,
        extra_body: JsonObject | None = None,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._model = model
        self._base_url = base_url or default_base_url
        self._api_key = api_key
        self._name = name
        self._service = service
        self._hint = hint
        self._context_hint = context_hint
        self._extra_body: JsonObject = extra_body or {}
        self._timeout_s = timeout_s
        self._transport = transport

    @property
    def name(self) -> str:
        return self._name

    def complete_json(self, request: StructuredRequest) -> LLMResponse:
        body: JsonObject = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.prompt},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": SCHEMA_NAME, "schema": request.json_schema},
            },
            **self._extra_body,
        }
        headers = {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}
        payload = post_json(
            base_url=self._base_url,
            path="/chat/completions",
            body=body,
            headers=headers,
            timeout_s=self._timeout_s,
            service=self._service,
            hint=self._hint,
            context_hint=self._context_hint,
            transport=self._transport,
        )
        content = _first_message_content(payload)
        data = extract_json_object(content) if content is not None else None
        if data is None:
            raise LLMResponseError(f"{self._service} answered without a JSON object.")
        return LLMResponse(data=data)


def _first_message_content(payload: JsonObject) -> str | None:
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return None
    message = choices[0].get("message")
    content = message.get("content") if isinstance(message, dict) else None
    return content if isinstance(content, str) else None
