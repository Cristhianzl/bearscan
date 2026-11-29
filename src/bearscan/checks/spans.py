import re
from collections.abc import Sequence

from bearscan.checks.rules import Rule
from bearscan.core.redaction import Span, mask_spans

CAPTURE_GROUP = "secret"


def secret_span(rule: Rule, match: re.Match[str]) -> Span:
    if CAPTURE_GROUP in rule.regex.groupindex and match.group(CAPTURE_GROUP) is not None:
        return match.span(CAPTURE_GROUP)
    return match.span()


def spans_overlap(span: Span, claimed: Sequence[Span]) -> bool:
    return any(span[0] < end and start < span[1] for start, end in claimed)


def redact_line(line: str, secret_rules: Sequence[Rule]) -> str:
    spans = [secret_span(rule, match) for rule in secret_rules for match in rule.regex.finditer(line)]
    return mask_spans(line, spans) if spans else line
