import re
from collections.abc import Mapping, Sequence

from pydantic import JsonValue

from bearscan.core.severity import Severity

# Why: tools still label findings with the 2021 list; OWASP 2025 renumbered it and folded SSRF into A01.
OWASP_2021_TO_2025 = {
    "A01": "A01",
    "A02": "A04",
    "A03": "A05",
    "A04": "A06",
    "A05": "A02",
    "A06": "A03",
    "A07": "A07",
    "A08": "A08",
    "A09": "A09",
    "A10": "A01",
}
OWASP_LABEL = re.compile(r"\b(A(?:0[1-9]|10)):(2021|2025)\b")
CWE_LABEL = re.compile(r"\bCWE-\d+\b")
CVSS_BANDS = ((9.0, Severity.CRITICAL), (7.0, Severity.HIGH), (4.0, Severity.MEDIUM), (0.1, Severity.LOW))


def as_strings(value: JsonValue) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def text_field(data: Mapping[str, JsonValue], key: str) -> str:
    value = data.get(key)
    return value if isinstance(value, str) else ""


def owasp_2025(labels: Sequence[str], default: str) -> str:
    mapped: str | None = None
    for label in labels:
        match = OWASP_LABEL.search(label)
        if match is None:
            continue
        code, year = match.groups()
        if year == "2025":
            return f"{code}:2025"
        mapped = mapped or f"{OWASP_2021_TO_2025[code]}:2025"
    return mapped or default


def first_cwe(labels: Sequence[str], default: str) -> str:
    for label in labels:
        match = CWE_LABEL.search(label)
        if match is not None:
            return match.group(0)
    return default


def severity_from_cvss(score: str) -> Severity | None:
    try:
        value = float(score)
    except ValueError:
        return None
    return next((severity for floor, severity in CVSS_BANDS if value >= floor), None)
