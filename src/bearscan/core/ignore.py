import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from bearscan.core.models import Finding

IGNORE_FILE = ".bearscanignore"
FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")
HEADER = (
    "# bearscan ignore file: findings listed here are suppressed in reports.\n"
    "# One entry per line: a fingerprint, and/or rule:<glob> and path:<glob>. Text after # is a note.\n"
)


@dataclass(frozen=True)
class IgnoreEntry:
    fingerprint: str | None = None
    rule: str | None = None
    path: str | None = None

    def matches(self, finding: Finding) -> bool:
        if self.fingerprint is not None and finding.id != self.fingerprint:
            return False
        if self.rule is not None and not fnmatchcase(finding.rule_id, self.rule):
            return False
        return self.path is None or fnmatchcase(finding.location.path, self.path)


@dataclass(frozen=True)
class IgnoreList:
    entries: tuple[IgnoreEntry, ...] = ()
    problems: tuple[str, ...] = ()


def load_ignore_file(path: Path) -> IgnoreList:
    try:
        return parse_ignore(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return IgnoreList()


def parse_ignore(text: str) -> IgnoreList:
    entries: list[IgnoreEntry] = []
    problems: list[str] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        tokens = raw.split("#", 1)[0].split()
        if not tokens:
            continue
        fields: dict[str, str] = {}
        for token in tokens:
            key, _, value = token.partition(":") if ":" in token else ("fingerprint", "", token)
            if key not in ("fingerprint", "rule", "path") or not value or key in fields:
                problems.append(f"{IGNORE_FILE} line {number}: cannot read '{token}'.")
                break
            fields[key] = value
        else:
            if "fingerprint" in fields and not FINGERPRINT.match(fields["fingerprint"]):
                problems.append(
                    f"{IGNORE_FILE} line {number}: '{fields['fingerprint']}' is not a fingerprint."
                )
                continue
            entries.append(IgnoreEntry(fields.get("fingerprint"), fields.get("rule"), fields.get("path")))
    return IgnoreList(tuple(entries), tuple(problems))


def apply_ignore(findings: Iterable[Finding], ignore: IgnoreList) -> list[Finding]:
    return [
        finding.model_copy(update={"suppressed": True})
        if not finding.suppressed and any(entry.matches(finding) for entry in ignore.entries)
        else finding
        for finding in findings
    ]


def append_fingerprints(path: Path, items: Sequence[tuple[str, str]]) -> int:
    existing = {entry.fingerprint for entry in load_ignore_file(path).entries if entry.fingerprint}
    new = [(fingerprint, note) for fingerprint, note in items if fingerprint not in existing]
    if not new:
        return 0
    lines = "".join(f"{fingerprint}  # {' '.join(note.split())[:120]}\n" for fingerprint, note in new)
    prefix = "" if path.exists() else HEADER
    with path.open("a", encoding="utf-8") as handle:
        handle.write(prefix + lines)
    return len(new)
