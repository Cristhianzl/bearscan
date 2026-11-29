from pydantic import BaseModel, ConfigDict, Field

from bearscan.core.roles import FileRole
from bearscan.core.severity import Severity, Verdict
from bearscan.core.standards import StandardId


class FrozenModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Location(FrozenModel):
    path: str
    line: int = Field(ge=1)
    column: int = Field(ge=1)


class Evidence(FrozenModel):
    snippet: str
    context_start: int = Field(ge=1)
    context: tuple[str, ...]


class Review(FrozenModel):
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str
    counterevidence: str
    fix: str
    reviewer: str


class Finding(FrozenModel):
    id: str
    rule_id: str
    title: str
    category: str
    severity: Severity
    cwe: str
    owasp: str
    location: Location
    evidence: Evidence
    remediation: str
    review: Review | None = None
    standards: tuple[StandardId, ...] = ()
    file_role: FileRole = "code"
    related_rules: tuple[str, ...] = ()
    suppressed: bool = False

    @property
    def actionable(self) -> bool:
        if self.suppressed:
            return False
        return self.review is None or self.review.verdict is not Verdict.FALSE_POSITIVE
