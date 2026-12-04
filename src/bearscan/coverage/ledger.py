from enum import StrEnum

from bearscan.core.models import FrozenModel


class CoverageArea(StrEnum):
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    INPUT_VALIDATION = "input-validation"
    ERROR_HANDLING = "error-handling"
    SESSION_MANAGEMENT = "session-management"
    DATA_PROTECTION = "data-protection"
    API_SECURITY = "api-security"
    CONFIGURATION = "configuration"


class CoverageStatus(StrEnum):
    COVERED = "covered"
    PARTIAL = "partial"
    UNCOVERED = "uncovered"
    SKIPPED = "skipped"


class CoverageEntry(FrozenModel):
    route: str
    method: str
    area: CoverageArea
    status: CoverageStatus = CoverageStatus.UNCOVERED
    tool: str = ""
    note: str = ""

    @property
    def key(self) -> tuple[str, str, CoverageArea]:
        return self.route, self.method, self.area


class CoverageLedger(FrozenModel):
    target: str
    entries: tuple[CoverageEntry, ...] = ()

    @property
    def gaps(self) -> tuple[CoverageEntry, ...]:
        return tuple(entry for entry in self.entries if entry.status is CoverageStatus.UNCOVERED)

    @property
    def coverage_pct(self) -> float:
        if not self.entries:
            return 0.0
        covered = sum(entry.status is CoverageStatus.COVERED for entry in self.entries)
        return covered / len(self.entries) * 100

    def mark(self, examined: CoverageEntry) -> "CoverageLedger":
        if examined.key not in {entry.key for entry in self.entries}:
            raise KeyError(f"{examined.method} {examined.route} is not in the ledger for {examined.area}.")
        entries = tuple(examined if entry.key == examined.key else entry for entry in self.entries)
        return self.model_copy(update={"entries": entries})
