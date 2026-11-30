import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from bearscan.checks.errors import RuleLoadError
from bearscan.core.severity import Severity
from bearscan.core.standards import StandardId

CATALOG_PACKAGE = "bearscan.checks"
CATALOG_DIR = "catalog"
CATALOG_FILES = ("secrets.toml", "javascript.toml", "python.toml", "llm.toml")


class RuleSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=r"^[a-z]+(\.[a-z0-9-]+)+$")
    title: str
    category: str
    severity: Severity
    cwe: str = Field(pattern=r"^CWE-\d+$")
    owasp: str = Field(pattern=r"^A(0[1-9]|10):2025$")
    pattern: str
    remediation: str
    extensions: tuple[str, ...] = ()
    unless: str | None = None
    secret: bool = False
    code_only: bool = False
    fallback: bool = False
    redact_context: bool = False
    min_entropy: float | None = None
    classifier: Literal["jwt"] | None = None
    standards: tuple[StandardId, ...] = ()


@dataclass(frozen=True)
class Rule:
    spec: RuleSpec
    regex: re.Pattern[str]
    unless: re.Pattern[str] | None

    def applies_to(self, suffix: str) -> bool:
        return not self.spec.extensions or suffix in self.spec.extensions


def load_rules() -> tuple[Rule, ...]:
    rules: list[Rule] = []
    for name in CATALOG_FILES:
        rules.extend(_load_catalog(name))
    _ensure_unique_ids(rules)
    return tuple(rules)


def _load_catalog(name: str) -> list[Rule]:
    resource = files(CATALOG_PACKAGE).joinpath(CATALOG_DIR, name)
    try:
        document = tomllib.loads(resource.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RuleLoadError(f"Cannot read rule catalog {name}: {exc}") from exc
    return [_compile(entry, name) for entry in document.get("rule", [])]


def _compile(entry: Mapping[str, object], catalog: str) -> Rule:
    try:
        spec = RuleSpec.model_validate(entry)
        regex = re.compile(spec.pattern)
        unless = re.compile(spec.unless) if spec.unless else None
    except (ValidationError, re.error) as exc:
        raise RuleLoadError(f"Invalid rule in {catalog}: {exc}") from exc
    return Rule(spec=spec, regex=regex, unless=unless)


def _ensure_unique_ids(rules: list[Rule]) -> None:
    seen: set[str] = set()
    for rule in rules:
        if rule.spec.id in seen:
            raise RuleLoadError(f"Duplicate rule id: {rule.spec.id}")
        seen.add(rule.spec.id)
