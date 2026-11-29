from collections.abc import Iterable

Span = tuple[int, int]

VISIBLE_PREFIX = 4
MIN_LENGTH_FOR_PREFIX = 12
ELLIPSIS = "..."


def mask_secret(value: str) -> str:
    prefix = value[:VISIBLE_PREFIX] if len(value) >= MIN_LENGTH_FOR_PREFIX else ""
    return f"{prefix}{ELLIPSIS}[redacted:{len(value)}]"


def mask_spans(text: str, spans: Iterable[Span]) -> str:
    pieces: list[str] = []
    cursor = 0
    for start, end in merge_spans(spans):
        pieces.append(text[cursor:start])
        pieces.append(mask_secret(text[start:end]))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def merge_spans(spans: Iterable[Span]) -> list[Span]:
    merged: list[Span] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def clip_text(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + ELLIPSIS
