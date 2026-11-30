import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from bearscan.adapters.standards import standards_for_cwe
from bearscan.checks.builder import SourceFile, build_evidence
from bearscan.core.fingerprint import compute_fingerprint
from bearscan.core.models import Finding, Location, Review
from bearscan.core.redaction import clip_text
from bearscan.core.severity import Severity, Verdict

RULE_PREFIX = "deep."
GROUND_WINDOW = 3
MIN_QUOTE_CHARS = 8
CONFIRMED_CONFIDENCE = 0.7
CRITICAL_CONFIDENCE = 0.8
MIN_CONFIDENCE = 0.4
MAX_TITLE_CHARS = 140
MAX_TEXT_CHARS = 600
CWE_PATTERN = re.compile(r"CWE-\d{1,5}")
# Why: OWASP labels come from the category, not the model, so a model cannot mislabel a finding.
CATEGORY_LABELS = {
    "access-control": ("CWE-862", "A01:2025"),
    "authentication": ("CWE-287", "A07:2025"),
    "injection": ("CWE-74", "A05:2025"),
    "ssrf": ("CWE-918", "A01:2025"),
    "data-exposure": ("CWE-200", "A01:2025"),
    "mass-assignment": ("CWE-915", "A01:2025"),
    "business-logic": ("CWE-840", "A06:2025"),
    "file-handling": ("CWE-22", "A01:2025"),
    "cryptography": ("CWE-327", "A04:2025"),
    "configuration": ("CWE-16", "A02:2025"),
}


class DeepItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    category: str
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    cwe: str = ""
    file: str
    line: int
    quote: str
    rationale: str = ""
    counterevidence: str = ""
    confidence: float = Field(ge=0.0, le=1.0)
    fix: str = ""
    test: str = ""


class DeepAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore")

    findings: list[DeepItem] = Field(default_factory=list)
    need_files: list[str] = Field(default_factory=list)


class TriagePick(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ref: str
    reason: str = ""


class TriageAnswer(BaseModel):
    model_config = ConfigDict(extra="ignore")

    routes: list[TriagePick] = Field(default_factory=list)


def ground(source: SourceFile, line: int, quote: str) -> int | None:
    target = _quote_line(quote)
    if len(target) < MIN_QUOTE_CHARS:
        return None
    nearby = sorted(range(max(1, line - GROUND_WINDOW), min(len(source.lines), line + GROUND_WINDOW) + 1),
                    key=lambda n: abs(n - line))  # fmt: skip
    for number in nearby:
        if target in _normalize(source.redacted[number - 1]):
            return number
    # Why: models sometimes miscount lines; an exact quote that appears once in the file is still proof.
    matches = [n for n, text in enumerate(source.redacted, start=1) if target in _normalize(text)]
    return matches[0] if len(matches) == 1 else None


def to_finding(item: DeepItem, source: SourceFile, line: int, reviewer: str) -> Finding:
    default_cwe, owasp = CATEGORY_LABELS.get(item.category, ("CWE-noinfo", "A06:2025"))
    candidate = item.cwe.strip().upper()
    cwe = candidate if CWE_PATTERN.fullmatch(candidate) else default_cwe
    severity = Severity(item.severity)
    if severity is Severity.CRITICAL and item.confidence < CRITICAL_CONFIDENCE:
        severity = Severity.HIGH
    rule_id = f"{RULE_PREFIX}{item.category}"
    verdict = Verdict.TRUE_POSITIVE if item.confidence >= CONFIRMED_CONFIDENCE else Verdict.UNCERTAIN
    return Finding(
        id=compute_fingerprint(rule_id, source.path, source.lines[line - 1], _quote_line(item.quote)),
        rule_id=rule_id,
        title=clip_text(item.title.strip(), MAX_TITLE_CHARS) or f"Possible {item.category} weakness",
        category=item.category,
        severity=severity,
        cwe=cwe,
        owasp=owasp,
        location=Location(path=source.path, line=line, column=1),
        evidence=build_evidence(source, line - 1, redact_context=False),
        remediation=_fix_and_test(item),
        review=Review(
            verdict=verdict,
            confidence=item.confidence,
            rationale=clip_text(item.rationale.strip(), MAX_TEXT_CHARS),
            counterevidence=clip_text(item.counterevidence.strip(), MAX_TEXT_CHARS),
            fix=clip_text(item.fix.strip(), MAX_TEXT_CHARS),
            reviewer=reviewer,
        ),
        standards=standards_for_cwe(cwe),
    )


def _fix_and_test(item: DeepItem) -> str:
    fix = clip_text(item.fix.strip(), MAX_TEXT_CHARS)
    test = clip_text(item.test.strip(), MAX_TEXT_CHARS)
    parts = [
        fix or "Add the missing check on this code path.",
        f"Confirm with a test: {test}" if test else "",
    ]
    return " ".join(part for part in parts if part)


def _quote_line(text: str) -> str:
    return next((_normalize(line) for line in text.splitlines() if line.strip()), "")


def _normalize(text: str) -> str:
    return " ".join(text.split())
