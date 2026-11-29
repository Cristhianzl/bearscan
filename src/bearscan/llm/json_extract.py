import json

from bearscan.llm.base import JsonObject

_DECODER = json.JSONDecoder()


def extract_json_object(text: str) -> JsonObject | None:
    start = text.find("{")
    while start != -1:
        try:
            value, _ = _DECODER.raw_decode(text, start)
        except json.JSONDecodeError:
            value = None
        if isinstance(value, dict):
            return value
        start = text.find("{", start + 1)
    return None
