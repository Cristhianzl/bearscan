from collections.abc import Iterable, Sequence

from bearscan.core.models import Finding
from bearscan.core.roles import classify_path, severity_for_role

STATEMENT_WINDOW = 3
BUILTIN_PREFIXES = frozenset({"secrets", "js", "py", "llm"})
# Why: secrets are already merged by value, CVEs by advisory, and URL findings have no source lines.
UNMERGED_CATEGORIES = frozenset({"secrets", "dependencies", "web"})
UNMERGED_CWES = frozenset({"CWE-noinfo"})


def refine_findings(findings: Iterable[Finding]) -> list[Finding]:
    return [apply_role(finding) for finding in merge_statements(findings)]


def merge_statements(findings: Iterable[Finding]) -> list[Finding]:
    items = list(findings)
    kept = [f for f in items if f.category in UNMERGED_CATEGORIES or f.cwe in UNMERGED_CWES]
    candidates = sorted(
        (f for f in items if f.category not in UNMERGED_CATEGORIES and f.cwe not in UNMERGED_CWES),
        key=lambda f: (f.location.path, f.cwe, f.location.line),
    )
    clusters: list[list[Finding]] = []
    for finding in candidates:
        if clusters and _same_statement(clusters[-1], finding):
            clusters[-1].append(finding)
        else:
            clusters.append([finding])
    return kept + [_primary(cluster) for cluster in clusters]


def apply_role(finding: Finding) -> Finding:
    # Why: findings that already carry a role (from a --docker run) must not be lowered twice.
    if finding.category == "web" or finding.file_role != "code":
        return finding
    role = classify_path(finding.location.path)
    if role == "code":
        return finding
    severity = severity_for_role(finding.severity, role, finding.category)
    return finding.model_copy(update={"file_role": role, "severity": severity})


def _same_statement(cluster: Sequence[Finding], finding: Finding) -> bool:
    head = cluster[0]
    if (head.location.path, head.cwe) != (finding.location.path, finding.cwe):
        return False
    if finding.location.line - max(member.location.line for member in cluster) > STATEMENT_WINDOW:
        return False
    # Why: two built-in hits on different lines are two statements; tools reporting one statement merge.
    return not (
        _is_builtin(finding)
        and any(_is_builtin(m) and m.location.line != finding.location.line for m in cluster)
    )


def _primary(cluster: Sequence[Finding]) -> Finding:
    best = min(cluster, key=lambda f: (f.severity.rank, not _is_builtin(f), -len(f.standards)))
    others = tuple(dict.fromkeys(f.rule_id for f in cluster if f.id != best.id))
    return best.model_copy(update={"related_rules": others}) if others else best


def _is_builtin(finding: Finding) -> bool:
    return finding.rule_id.split(".", 1)[0] in BUILTIN_PREFIXES
