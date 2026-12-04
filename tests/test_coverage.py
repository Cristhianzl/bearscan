import pytest

from bearscan.analysis.model import Route, Symbol
from bearscan.coverage.collector import ROUTE_AREAS, build_ledger
from bearscan.coverage.ledger import CoverageArea, CoverageEntry, CoverageLedger, CoverageStatus

ROUTE = Route("api.py", 1, ("GET", "DELETE"), "/orders/{id}", "fastapi", Symbol("api.py", "order", 1, 9))


def examined(method: str, status: CoverageStatus = CoverageStatus.COVERED) -> CoverageEntry:
    return CoverageEntry(
        route="/orders/{id}", method=method, area=CoverageArea.AUTHORIZATION, status=status, tool="access"
    )


def test_should_list_every_method_and_area_once_when_routes_repeat() -> None:
    ledger = build_ledger("app", [ROUTE, ROUTE])

    assert len(ledger.entries) == len(ROUTE.methods) * len(ROUTE_AREAS)
    assert ledger.gaps == ledger.entries


def test_should_cover_only_the_examined_method() -> None:
    ledger = build_ledger("app", [ROUTE]).mark(examined("GET"))

    covered = [entry.method for entry in ledger.entries if entry.status is CoverageStatus.COVERED]
    assert covered == ["GET"]
    assert ledger.coverage_pct == 12.5


def test_should_not_count_partial_or_skipped_as_covered() -> None:
    ledger = build_ledger("app", [ROUTE]).mark(examined("GET", CoverageStatus.PARTIAL))

    assert ledger.mark(examined("DELETE", CoverageStatus.SKIPPED)).coverage_pct == 0.0


def test_should_reject_a_route_that_is_not_in_the_ledger() -> None:
    with pytest.raises(KeyError, match="PATCH"):
        build_ledger("app", [ROUTE]).mark(examined("PATCH"))


def test_should_report_no_coverage_when_there_are_no_routes() -> None:
    assert CoverageLedger(target="app").coverage_pct == 0.0
