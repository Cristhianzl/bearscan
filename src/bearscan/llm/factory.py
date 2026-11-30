from dataclasses import dataclass
from enum import StrEnum

from bearscan.llm.base import JsonObject, LLMProvider
from bearscan.llm.claude_code import ClaudeCodeProvider
from bearscan.llm.codex import CodexProvider
from bearscan.llm.errors import LLMConfigError
from bearscan.llm.ollama import OllamaProvider
from bearscan.llm.openai_compat import OpenAICompatibleProvider

LLAMA_BASE_URL = "http://localhost:8080/v1"
LLAMA_HINT = "Start it with `bearscan model serve` (or `llama-server -hf <repo>:<quant>`)."
LLAMA_CONTEXT_HINT = (
    "Restart the server with a larger context: `bearscan model serve` sizes it for each model, or pass "
    "`--ctx-size 32768` to llama-server."
)
# Why: with thinking on, a batch of 5 findings took 2.5-5 minutes on a laptop (3k-6k thinking tokens) against
# ~26 s without, which stretches a scan into hours; the answer still carries a rationale and counterevidence.
LLAMA_EXTRA_BODY: JsonObject = {"chat_template_kwargs": {"enable_thinking": False}}


class ProviderName(StrEnum):
    CLAUDE_CODE = "claude-code"
    CODEX = "codex"
    OLLAMA = "ollama"
    LLAMA = "llama"
    LITELLM = "litellm"


@dataclass(frozen=True)
class ProviderSettings:
    name: ProviderName
    model: str | None = None
    base_url: str | None = None
    api_key: str | None = None


def build_provider(settings: ProviderSettings) -> LLMProvider:
    if settings.name is ProviderName.CLAUDE_CODE:
        return ClaudeCodeProvider(model=settings.model)
    if settings.name is ProviderName.CODEX:
        return CodexProvider(model=settings.model)
    if settings.name is ProviderName.OLLAMA:
        return OllamaProvider(model=settings.model, base_url=settings.base_url)
    if settings.name is ProviderName.LLAMA:
        return OpenAICompatibleProvider(
            model=settings.model or "local",
            base_url=settings.base_url,
            name="llama",
            service="llama.cpp",
            hint=LLAMA_HINT,
            context_hint=LLAMA_CONTEXT_HINT,
            default_base_url=LLAMA_BASE_URL,
            extra_body=LLAMA_EXTRA_BODY,
        )
    if not settings.model:
        raise LLMConfigError("--llm litellm needs --model (the model name configured in your LiteLLM proxy).")
    return OpenAICompatibleProvider(
        model=settings.model, base_url=settings.base_url, api_key=settings.api_key
    )
