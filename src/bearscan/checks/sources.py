from collections.abc import Sequence
from pathlib import Path

from bearscan.checks.builder import SourceFile, build_evidence, make_source
from bearscan.checks.files import read_source_text
from bearscan.checks.rules import Rule
from bearscan.core.models import Evidence


class EvidenceReader:
    def __init__(self, root: Path, rules: Sequence[Rule]) -> None:
        self._root = root.resolve()
        self._rules = rules
        self._cache: dict[str, SourceFile | None] = {}

    def __call__(self, relative_path: str, line: int) -> Evidence | None:
        source = self.source(relative_path)
        if source is None or not 1 <= line <= len(source.lines):
            return None
        return build_evidence(source, line - 1, redact_context=False)

    def source(self, relative_path: str) -> SourceFile | None:
        if relative_path not in self._cache:
            self._cache[relative_path] = self._load(relative_path)
        return self._cache[relative_path]

    def _load(self, relative_path: str) -> SourceFile | None:
        path = self._root / relative_path
        try:
            # Why: paths come from external tool output, so never follow one outside the scanned root.
            if path.is_symlink() or not path.resolve().is_relative_to(self._root) or not path.is_file():
                return None
            text = read_source_text(path)
        except OSError:
            return None
        if text is None:
            return None
        suffix = path.suffix.lower()
        secret_rules = [rule for rule in self._rules if rule.spec.secret and rule.applies_to(suffix)]
        return make_source(text, relative_path, secret_rules)
