import json
from pathlib import Path

import pytest

from bearscan.adapters.semgrep import parse_semgrep_report
from bearscan.checks.engine import scan_text
from bearscan.checks.refine import apply_role, merge_statements, refine_findings
from bearscan.checks.rules import load_rules
from bearscan.core.ignore import append_fingerprints, apply_ignore, load_ignore_file, parse_ignore
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.roles import classify_path
from bearscan.core.severity import Severity

RULES = load_rules()


def finding(
    rule: str, path: str, line: int, cwe: str = "CWE-89", severity: Severity = Severity.HIGH
) -> Finding:
    return Finding(
        id=f"{rule}:{path}:{line}"[:16].ljust(16, "0"),
        rule_id=rule,
        title=rule,
        category="injection",
        severity=severity,
        cwe=cwe,
        owasp="A05:2025",
        location=Location(path=path, line=line, column=1),
        evidence=Evidence(snippet="x", context_start=line, context=("x",)),
        remediation="Fix.",
    )


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("backend/alembic/versions/0012_add_rankings.py", "migration"),
        ("backend/tests/conftest.py", "test"),
        ("web-app/src/components/Card.test.tsx", "test"),
        ("backend/tests/fixtures/users.json", "fixture"),
        ("docs/setup.md", "docs"),
        ("backend/tests/README.md", "test"),
        (".env.example", "example"),
        ("examples/demo/app.py", "example"),
        ("backend/app/api/v1/admin/stores.py", "code"),
    ],
)
def test_should_classify_file_role_from_its_path(path: str, role: str) -> None:
    assert classify_path(path) == role


def test_should_lower_severity_and_tag_when_finding_is_in_a_migration() -> None:
    adjusted = apply_role(finding("py.sql-string-built", "backend/alembic/versions/0012.py", 9))

    assert (adjusted.file_role, adjusted.severity) == ("migration", Severity.MEDIUM)


def test_should_keep_secret_severity_when_secret_is_in_a_test() -> None:
    secret = finding(
        "secrets.aws-access-key-id", "tests/test_aws.py", 3, cwe="CWE-798", severity=Severity.CRITICAL
    )
    secret = secret.model_copy(update={"category": "secrets"})

    adjusted = apply_role(secret)

    assert (adjusted.file_role, adjusted.severity) == ("test", Severity.CRITICAL)


def test_should_not_lower_twice_when_role_was_already_applied() -> None:
    once = apply_role(finding("py.sql-string-built", "migrations/0001.py", 4))

    assert apply_role(once) == once


def test_should_merge_tool_reports_of_one_statement_with_the_builtin_finding() -> None:
    merged = merge_statements(
        [
            finding("py.sql-string-built", "app/db.py", 12),
            finding("semgrep.python.sqlalchemy.security.sqlalchemy-execute-raw-query", "app/db.py", 10),
            finding(
                "semgrep.python.lang.security.audit.formatted-sql-query",
                "app/db.py",
                11,
                severity=Severity.LOW,
            ),
        ]
    )

    [primary] = merged
    assert primary.rule_id == "py.sql-string-built"
    assert set(primary.related_rules) == {
        "semgrep.python.sqlalchemy.security.sqlalchemy-execute-raw-query",
        "semgrep.python.lang.security.audit.formatted-sql-query",
    }


def test_should_keep_two_builtin_findings_on_different_lines_apart() -> None:
    merged = merge_statements(
        [finding("py.subprocess-shell", "a.py", 1, "CWE-78"), finding("py.os-command", "a.py", 2, "CWE-78")]
    )

    assert len(merged) == 2


def test_should_not_merge_findings_further_than_three_lines_apart_or_with_another_cwe() -> None:
    merged = merge_statements(
        [
            finding("py.sql-string-built", "a.py", 1),
            finding("semgrep.x", "a.py", 9),
            finding("semgrep.y", "a.py", 1, "CWE-78"),
        ]
    )

    assert len(merged) == 3


def test_should_rank_semgrep_audit_rules_as_low(tmp_path: Path) -> None:
    result = {
        "check_id": "python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text",
        "path": "app.py",
        "start": {"line": 1},
        "extra": {
            "severity": "ERROR",
            "metadata": {"category": "security", "cwe": ["CWE-89: SQL Injection"]},
        },
    }

    [audit] = parse_semgrep_report(json.dumps({"results": [result]}), tmp_path, None).findings

    assert audit.severity is Severity.LOW


def test_should_skip_database_urls_that_point_at_localhost() -> None:
    line = "TEST_POSTGRES_URL=postgresql://postgres:s3cretpw@localhost:5436/postgres\n"

    assert [
        f.rule_id for f in scan_text(line, "backend/tests/README.md", RULES) if "database" in f.rule_id
    ] == []


def test_should_parse_fingerprints_and_rule_path_globs_from_the_ignore_file() -> None:
    ignore = parse_ignore(
        "# notes\n0123456789abcdef  # test fixture\nrule:py.sql-string-built path:backend/alembic/**\n"
        "path:docs/*\nnot-a-fingerprint\nrule:\n"
    )

    assert len(ignore.entries) == 3
    assert len(ignore.problems) == 2


def test_should_mark_matching_findings_as_suppressed_and_not_actionable() -> None:
    ignore = parse_ignore("rule:py.sql-string-built path:backend/alembic/**\n")
    matched = finding("py.sql-string-built", "backend/alembic/versions/1.py", 3)
    other = finding("py.sql-string-built", "backend/app/db.py", 3)

    marked = apply_ignore([matched, other], ignore)

    assert [f.suppressed for f in marked] == [True, False]
    assert not marked[0].actionable


def test_should_append_only_new_fingerprints_with_their_reason(tmp_path: Path) -> None:
    path = tmp_path / ".bearscanignore"

    first = append_fingerprints(path, [("0123456789abcdef", "migration with constant names")])
    second = append_fingerprints(path, [("0123456789abcdef", "again"), ("fedcba9876543210", "docs example")])

    assert (first, second) == (1, 1)
    assert len(load_ignore_file(path).entries) == 2
    assert path.read_text(encoding="utf-8").startswith("# bearscan ignore file")


def test_should_merge_and_tag_in_one_pass_when_refining() -> None:
    refined = refine_findings(
        [
            finding("py.sql-string-built", "backend/alembic/versions/1.py", 5),
            finding("semgrep.raw", "backend/alembic/versions/1.py", 4),
        ]
    )

    [only] = refined
    assert (only.file_role, only.severity, only.related_rules) == (
        "migration",
        Severity.MEDIUM,
        ("semgrep.raw",),
    )
