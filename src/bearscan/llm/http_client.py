from collections.abc import Mapping

import httpx

from bearscan.llm.base import JsonObject
from bearscan.llm.errors import LLMContextError, LLMResponseError, LLMUnavailableError

ERROR_BODY_CHARS = 400
# llama.cpp answers 400 "exceed_context_size_error" for a prompt that does not fit and 500 "Context size has
# been exceeded" when the answer runs out of room; OpenAI-compatible proxies use "context_length_exceeded".
CONTEXT_MARKERS = ("exceed_context_size_error", "context size has been exceeded", "context_length_exceeded")


def post_json(
    *,
    base_url: str,
    path: str,
    body: JsonObject,
    headers: Mapping[str, str],
    timeout_s: float,
    service: str,
    hint: str,
    context_hint: str = "",
    transport: httpx.BaseTransport | None = None,
) -> JsonObject:
    try:
        with httpx.Client(base_url=base_url, timeout=timeout_s, transport=transport) as client:
            response = client.post(path, json=body, headers=dict(headers))
    except httpx.ConnectError as exc:
        raise LLMUnavailableError(f"{service} is not reachable at {base_url}. {hint}") from exc
    except httpx.TimeoutException as exc:
        raise LLMResponseError(f"{service} did not answer within {timeout_s:.0f}s.") from exc
    except httpx.HTTPError as exc:
        raise LLMResponseError(f"{service} request failed: {exc}") from exc
    if response.status_code == httpx.codes.NOT_FOUND:
        raise LLMUnavailableError(f"{service} returned 404: {response.text[:ERROR_BODY_CHARS]} {hint}")
    if response.is_error and any(marker in response.text.lower() for marker in CONTEXT_MARKERS):
        raise LLMContextError(
            f"{service} ran out of context: {_error_message(response)} {context_hint}".strip()
        )
    if response.is_error:
        raise LLMResponseError(
            f"{service} returned HTTP {response.status_code}: {response.text[:ERROR_BODY_CHARS]}"
        )
    try:
        payload = response.json()
    except ValueError as exc:
        raise LLMResponseError(f"{service} returned a body that is not JSON.") from exc
    if not isinstance(payload, dict):
        raise LLMResponseError(f"{service} returned an unexpected payload.")
    return payload


def _error_message(response: httpx.Response) -> str:
    try:
        payload = response.json()
    except ValueError:
        return response.text[:ERROR_BODY_CHARS]
    error = payload.get("error") if isinstance(payload, dict) else None
    message = error.get("message") if isinstance(error, dict) else None
    return message if isinstance(message, str) else response.text[:ERROR_BODY_CHARS]
