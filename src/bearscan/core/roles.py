import re
from typing import Literal

from bearscan.core.severity import Severity

FileRole = Literal["code", "test", "migration", "fixture", "docs", "example"]

# Why: ordered so a fixture under tests/ is reported as a fixture, and a migration test as a test.
ROLE_PATTERNS: tuple[tuple[FileRole, re.Pattern[str]], ...] = (
    ("fixture", re.compile(r"(^|/)(fixtures?|__fixtures__|testdata|test-data|__mocks__|mocks?)(/|$)")),
    (
        "test",
        re.compile(
            r"(^|/)(tests?|__tests__|specs?|e2e|cypress|playwright)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$"
            r"|\.(test|spec)\.[a-z]+$|(^|/)conftest\.py$"
        ),
    ),
    ("migration", re.compile(r"(^|/)(migrations?|alembic|migrate)(/|$)")),
    ("example", re.compile(r"(^|/)(examples?|samples?|demos?)(/|$)|\.(example|sample|template)(\.[a-z]+)?$")),
    ("docs", re.compile(r"(^|/)docs?(/|$)|\.(md|mdx|rst|adoc|txt)$")),
)
# Why: a leaked credential is just as live in a README or a test as in production code.
CATEGORIES_KEPT_AT_SEVERITY = frozenset({"secrets", "dependencies"})
LOWER_SEVERITY = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}


def classify_path(path: str) -> FileRole:
    normalized = path.replace("\\", "/").lower()
    return next((role for role, pattern in ROLE_PATTERNS if pattern.search(normalized)), "code")


def severity_for_role(severity: Severity, role: FileRole, category: str) -> Severity:
    if role == "code" or category in CATEGORIES_KEPT_AT_SEVERITY:
        return severity
    return LOWER_SEVERITY[severity]
