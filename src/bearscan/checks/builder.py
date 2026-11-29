import re
from collections.abc import Sequence
from dataclasses import dataclass

from bearscan.checks.entropy import shannon_entropy
from bearscan.checks.jwt import classify_jwt
from bearscan.checks.rules import Rule
from bearscan.checks.spans import redact_line
from bearscan.core.fingerprint import compute_fingerprint, secret_fingerprint
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.redaction import Span, clip_text

CONTEXT_RADIUS = 2
MAX_LINE_CHARS = 240
REDACTED_CONTEXT = "[context redacted]"


@dataclass(frozen=True)
class SourceFile:
    path: str
    lines: list[str]
    redacted: list[str]


def make_source(text: str, relative_path: str, secret_rules: Sequence[Rule]) -> SourceFile:
    lines = text.splitlines()
    return SourceFile(relative_path, lines, [redact_line(line, secret_rules) for line in lines])


def build_finding(
    source: SourceFile, index: int, rule: Rule, match: re.Match[str], span: Span
) -> Finding | None:
    value = match.string[span[0] : span[1]]
    if rule.spec.min_entropy is not None and shannon_entropy(value) < rule.spec.min_entropy:
        return None
    severity, title = rule.spec.severity, rule.spec.title
    if rule.spec.classifier == "jwt":
        classified = classify_jwt(match.group(0), severity, title)
        if classified is None:
            return None
        severity, title = classified
    return Finding(
        id=(
            secret_fingerprint(source.path, value)
            if rule.spec.secret
            else compute_fingerprint(rule.spec.id, source.path, source.lines[index], match.group(0))
        ),
        rule_id=rule.spec.id,
        title=title,
        category=rule.spec.category,
        severity=severity,
        cwe=rule.spec.cwe,
        owasp=rule.spec.owasp,
        location=Location(path=source.path, line=index + 1, column=match.start() + 1),
        evidence=build_evidence(source, index, rule.spec.redact_context),
        remediation=rule.spec.remediation,
        standards=rule.spec.standards,
    )


def build_evidence(source: SourceFile, index: int, redact_context: bool) -> Evidence:
    start = max(0, index - CONTEXT_RADIUS)
    end = min(len(source.lines), index + CONTEXT_RADIUS + 1)
    snippet = clip_text(source.redacted[index], MAX_LINE_CHARS)
    if redact_context:
        context = tuple(snippet if line == index else REDACTED_CONTEXT for line in range(start, end))
    else:
        context = tuple(clip_text(source.redacted[line], MAX_LINE_CHARS) for line in range(start, end))
    return Evidence(snippet=snippet, context_start=start + 1, context=context)
