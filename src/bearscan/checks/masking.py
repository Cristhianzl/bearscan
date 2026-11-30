import io
import tokenize
from collections.abc import Sequence

from bearscan.core.redaction import Span

PYTHON_SUFFIXES = frozenset({".py"})
JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_PY_TEXT_TOKENS = frozenset(
    getattr(tokenize, name)
    for name in (
        "COMMENT",
        "STRING",
        "FSTRING_START",
        "FSTRING_MIDDLE",
        "FSTRING_END",
        "TSTRING_START",
        "TSTRING_MIDDLE",
        "TSTRING_END",
    )
    if hasattr(tokenize, name)
)
_CODE, _BLOCK, _SINGLE, _DOUBLE, _TEMPLATE = "code", "block", "single", "double", "template"
_OPENERS = {"'": _SINGLE, '"': _DOUBLE, "`": _TEMPLATE}
_CLOSERS = {_SINGLE: "'", _DOUBLE: '"', _TEMPLATE: "`"}


def non_code_spans(text: str, suffix: str, lines: Sequence[str]) -> list[list[Span]] | None:
    """Per line, the spans holding comments or string literals (Python) or comments (JavaScript)."""
    if suffix in JS_SUFFIXES:
        scanner = _JsCommentScanner()
        return [scanner.scan(line) for line in lines]
    if suffix not in PYTHON_SUFFIXES:
        return None
    spans = _python_spans(text)
    # Why: tokenize splits lines on "\n" only while the engine uses str.splitlines, so on files with form
    # feeds or a lone "\r" the rows would drift and hide matches on the wrong lines.
    return spans if spans is not None and len(spans) == len(lines) else None


def starts_in(position: int, spans: Sequence[Span]) -> bool:
    return any(start <= position < end for start, end in spans)


def _python_spans(text: str) -> list[list[Span]] | None:
    lengths = [len(line) for line in io.StringIO(text).readlines()]
    spans: list[list[Span]] = [[] for _ in lengths]
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type in _PY_TEXT_TOKENS:
                _add_token(spans, lengths, token.start, token.end)
    except (tokenize.TokenError, SyntaxError):
        return None
    return spans


def _add_token(spans: list[list[Span]], lengths: Sequence[int], start: Span, end: Span) -> None:
    (first_row, first_col), (last_row, last_col) = start, end
    for row in range(first_row, min(last_row, len(spans)) + 1):
        begin = first_col if row == first_row else 0
        finish = last_col if row == last_row else lengths[row - 1]
        if finish > begin:
            spans[row - 1].append((begin, finish))


class _JsCommentScanner:
    def __init__(self) -> None:
        self._state = _CODE
        self._templates: list[int] = []

    def scan(self, line: str) -> list[Span]:
        spans: list[Span] = []
        # Why: a quote still open at the end of a line is JSX text ("Don't"); JS strings never span lines.
        if self._state in (_SINGLE, _DOUBLE):
            self._state = _CODE
        block_start, col = 0, 0
        while col < len(line):
            if self._state == _BLOCK:
                end = line.find("*/", col)
                if end < 0:
                    break
                spans.append((block_start, end + 2))
                self._state, col = _CODE, end + 2
            elif self._state == _CODE:
                if _line_comment_at(line, col):
                    spans.append((col, len(line)))
                    return spans
                if line.startswith("/*", col):
                    self._state, block_start, col = _BLOCK, col, col + 2
                else:
                    col = self._code_char(line, col)
            else:
                col = self._literal_char(line, col)
        if self._state == _BLOCK:
            spans.append((block_start, len(line)))
        return spans

    def _code_char(self, line: str, col: int) -> int:
        char = line[col]
        if char in _OPENERS:
            self._state = _OPENERS[char]
        elif char == "{" and self._templates:
            self._templates[-1] += 1
        elif char == "}" and self._templates:
            if self._templates[-1] == 0:
                self._templates.pop()
                self._state = _TEMPLATE
            else:
                self._templates[-1] -= 1
        return col + 1

    def _literal_char(self, line: str, col: int) -> int:
        char = line[col]
        if char == "\\":
            return col + 2
        if self._state == _TEMPLATE and line.startswith("${", col):
            self._templates.append(0)
            self._state = _CODE
            return col + 2
        if char == _CLOSERS[self._state]:
            self._state = _CODE
        return col + 1


def _line_comment_at(line: str, col: int) -> bool:
    # Why: "http://" in JSX text and "\//" in a regex literal are not comments.
    return line.startswith("//", col) and (col == 0 or line[col - 1] not in ":\\")
