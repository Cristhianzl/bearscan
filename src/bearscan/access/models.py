from dataclasses import dataclass
from enum import StrEnum

from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.auth.models import Identity
from bearscan.core.models import Finding, FrozenModel
from bearscan.core.severity import Severity
from bearscan.evidence.http import HttpExchange, ProofLevel, build_http_evidence

TOOL = "access"


class AccessControlCategory(StrEnum):
    BOLA = "bola"
    BFLA = "bfla"


class AccessControlResult(StrEnum):
    VULNERABLE = "vulnerable"
    SECURE = "secure"
    INCONCLUSIVE = "inconclusive"


CWES = {AccessControlCategory.BOLA: "CWE-639", AccessControlCategory.BFLA: "CWE-285"}
STANDARDS = {AccessControlCategory.BOLA: "API1:2023", AccessControlCategory.BFLA: "API5:2023"}
REMEDIATION = {
    AccessControlCategory.BOLA: "Check on the server that the caller owns the object before returning it.",
    AccessControlCategory.BFLA: "Check the caller's role on the server before running a privileged function.",
}


@dataclass(frozen=True)
class Account:
    identity: Identity
    owned_paths: tuple[str, ...]
    privileged_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.owned_paths:
            raise ValueError(f"{self.identity.label} needs a path it owns, to prove its session works.")

    @property
    def protected(self) -> tuple[tuple[AccessControlCategory, str], ...]:
        return (
            *((AccessControlCategory.BOLA, path) for path in self.owned_paths),
            *((AccessControlCategory.BFLA, path) for path in self.privileged_paths),
        )


class AccessControlCheck(FrozenModel):
    owner: str
    other: str
    url: str
    category: AccessControlCategory
    result: AccessControlResult
    detail: str
    exchanges: tuple[HttpExchange, ...] = ()

    def to_finding(self) -> Finding:
        issue = UrlIssue(
            tool=TOOL,
            check=self.category,
            title=f"{self.other} can read what belongs to {self.owner}",
            severity=Severity.HIGH,
            detail=self.detail,
            remediation=REMEDIATION[self.category],
            cwe=CWES[self.category],
            owasp="A01:2025",
            standards=(STANDARDS[self.category],),
        )
        evidence = build_http_evidence(ProofLevel.CONFIRMED, self.exchanges)
        return build_url_finding(self.url, issue).model_copy(update={"evidence": evidence})
