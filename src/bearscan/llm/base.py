from typing import Protocol

from pydantic import BaseModel, ConfigDict, JsonValue

JsonObject = dict[str, JsonValue]


class StructuredRequest(BaseModel):
    model_config = ConfigDict(frozen=True)

    system: str
    prompt: str
    json_schema: JsonObject


class LLMResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    data: JsonObject
    cost_usd: float | None = None


class LLMProvider(Protocol):
    @property
    def name(self) -> str: ...

    def complete_json(self, request: StructuredRequest) -> LLMResponse: ...
