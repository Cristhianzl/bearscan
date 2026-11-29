from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from bearscan.checks.builder import SourceFile, build_finding, make_source
from bearscan.checks.files import collect_files, read_source_text
from bearscan.checks.rules import Rule
from bearscan.checks.spans import secret_span, spans_overlap
from bearscan.core.models import Finding
from bearscan.core.redaction import Span

GIT_AWARE_NOTE = "Files ignored by .gitignore were not scanned."


@dataclass(frozen=True)
class EngineResult:
    findings: tuple[Finding, ...]
    files_scanned: int
    files_skipped: int
    read_errors: int
    notes: tuple[str, ...]


def scan_path(root: Path, rules: Sequence[Rule]) -> EngineResult:
    inventory = collect_files(root)
    findings: list[Finding] = []
    scanned = skipped = errors = 0
    for path in inventory.files:
        try:
            text = read_source_text(path)
        except OSError:
            errors += 1
            continue
        if text is None:
            skipped += 1
            continue
        scanned += 1
        findings.extend(scan_text(text, path.relative_to(root).as_posix(), rules))
    notes = [GIT_AWARE_NOTE] if inventory.git_aware else []
    if errors:
        notes.append(f"{errors} files could not be read.")
    return EngineResult(
        merge_findings(_most_specific(findings)), scanned, inventory.skipped + skipped, errors, tuple(notes)
    )


def scan_text(text: str, relative_path: str, rules: Sequence[Rule]) -> Iterator[Finding]:
    suffix = Path(relative_path).suffix.lower()
    applicable = [rule for rule in rules if rule.applies_to(suffix)]
    if not applicable:
        return
    source = make_source(text, relative_path, [rule for rule in applicable if rule.spec.secret])
    for index, line in enumerate(source.lines):
        yield from _scan_line(source, index, line, applicable)


def _scan_line(source: SourceFile, index: int, line: str, rules: Sequence[Rule]) -> Iterator[Finding]:
    claimed: list[Span] = []
    for rule in rules:
        if rule.unless is not None and rule.unless.search(line):
            continue
        for match in rule.regex.finditer(line):
            span = secret_span(rule, match)
            if rule.spec.fallback and spans_overlap(span, claimed):
                continue
            if rule.spec.secret:
                claimed.append(span)
            finding = build_finding(source, index, rule, match, span)
            if finding is not None:
                yield finding


def merge_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.id, finding)
    return tuple(sorted(unique.values(), key=lambda f: (f.severity.rank, f.location.path, f.location.line)))


def _most_specific(findings: Iterable[Finding]) -> list[Finding]:
    # Why: a generic rule and a targeted one (eval vs. eval of model output) on one line are one weakness;
    # the targeted finding has the better title, remediation, and standards.
    chosen: dict[tuple[str, int, str], Finding] = {}
    for finding in findings:
        key = (finding.location.path, finding.location.line, finding.cwe)
        current = chosen.get(key)
        if current is None or len(finding.standards) > len(current.standards):
            chosen[key] = finding
    return list(chosen.values())
