import re
from collections.abc import Iterable
from functools import cache

from bearscan.checks.rules import Rule, load_rules
from bearscan.checks.spans import redact_line
from bearscan.web.exposure import SENSITIVE_KEY

REDACTED = "[redacted]"
SECRET_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "x-csrf-token"}
)
JSON_PAIR = re.compile(r'(?P<lead>"(?P<key>[^"\\]+)"\s*:\s*)(?:"(?:[^"\\]|\\.)*"|[^\s,{}\[\]"]+)')
FORM_PAIR = re.compile(r"(?P<lead>(?P<key>[\w.-]+)=)[^&\s;\"'<>]+")
PERSONAL_DATA = re.compile(
    r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+"
    r"|\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"
    r"|\b\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}\b"
    r"|(?:\+\d{1,3}[ -]?)?\(?\b\d{2,3}\)?[ .-]\d{3,5}[.-]\d{4}\b"
)


def redact_text(text: str) -> str:
    text = "\n".join(redact_line(line, _secret_rules()) for line in text.splitlines())
    text = FORM_PAIR.sub(_redact_pair, JSON_PAIR.sub(_redact_pair, text))
    return PERSONAL_DATA.sub(REDACTED, text)


def redact_headers(headers: Iterable[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple((name, _redact_header(name.lower(), value)) for name, value in headers)


def _redact_header(name: str, value: str) -> str:
    if name in SECRET_HEADERS:
        return REDACTED
    if name == "set-cookie":
        cookie, separator, attributes = value.partition(";")
        return f"{cookie.partition('=')[0]}={REDACTED}{separator}{attributes}"
    return redact_text(value)


def _redact_pair(match: re.Match[str]) -> str:
    key = match["key"]
    if SENSITIVE_KEY.match(key) or "token" in key.lower():
        return f"{match['lead']}{REDACTED}"
    return match[0]


@cache
def _secret_rules() -> tuple[Rule, ...]:
    return tuple(rule for rule in load_rules() if rule.spec.secret)
