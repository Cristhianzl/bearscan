import json
import re
from collections.abc import Iterator, Sequence

from pydantic import JsonValue

from bearscan.adapters.web import UrlIssue
from bearscan.checks.engine import scan_text
from bearscan.checks.rules import Rule
from bearscan.core.severity import Severity
from bearscan.web.snapshot import Snapshot

TOOL = "web"
MAX_DEPTH = 8
EXPOSURE_STANDARDS = ("API3:2023",)
SENSITIVE_KEY = re.compile(
    r"^(password|passwd|pwd|password_?hash|hashed_?password|secret|client_?secret|api_?key|access_?token"
    r"|refresh_?token|auth_?token|session_?token|private_?key|ssn|cpf|card_?number|cvv)$",
    re.IGNORECASE,
)
FIELDS_FIX = (
    "Return only the fields the client needs: build responses from an explicit allow-list (a response schema "
    "or DTO) instead of serializing whole database objects."
)
SECRET_FIX = "Stop returning credentials to clients, rotate the exposed value, and keep it server-side."  # noqa: S105


def exposure_issues(response: Snapshot, rules: Sequence[Rule]) -> Iterator[UrlIssue]:
    if not response.is_json or not response.body:
        return
    try:
        data: JsonValue = json.loads(response.body)
    except ValueError:
        return
    keys = sorted(set(_sensitive_keys(data, 0)))
    if keys:
        yield UrlIssue(
            tool=TOOL,
            check="sensitive-fields",
            title=f"API response exposes sensitive fields: {', '.join(keys)}",
            severity=Severity.HIGH,
            detail=f"{response.url} returns {', '.join(keys)}",
            remediation=FIELDS_FIX,
            cwe="CWE-213",
            owasp="A01:2025",
            standards=EXPOSURE_STANDARDS,
        )
    secret_rules = [rule for rule in rules if rule.spec.secret]
    for finding in scan_text(response.body, "response.json", secret_rules):
        yield UrlIssue(
            tool=TOOL,
            check=f"secret-{finding.rule_id}",
            title=f"Secret in API response: {finding.title}",
            severity=finding.severity,
            detail=f"{response.url}: {finding.evidence.snippet}",
            remediation=SECRET_FIX,
            cwe=finding.cwe,
            owasp="A01:2025",
            standards=EXPOSURE_STANDARDS,
        )


def _sensitive_keys(data: JsonValue, depth: int) -> Iterator[str]:
    if depth > MAX_DEPTH:
        return
    if isinstance(data, dict):
        for key, value in data.items():
            if SENSITIVE_KEY.match(key) and value not in (None, "", [], {}):
                yield key
            yield from _sensitive_keys(value, depth + 1)
    elif isinstance(data, list):
        for item in data:
            yield from _sensitive_keys(item, depth + 1)
