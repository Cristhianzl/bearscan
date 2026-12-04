from collections.abc import Sequence

from bearscan.analysis.model import Route
from bearscan.coverage.ledger import CoverageArea, CoverageEntry, CoverageLedger

ROUTE_AREAS = (
    CoverageArea.API_SECURITY,
    CoverageArea.AUTHORIZATION,
    CoverageArea.INPUT_VALIDATION,
    CoverageArea.CONFIGURATION,
)


def build_ledger(target: str, routes: Sequence[Route]) -> CoverageLedger:
    entries = {
        entry.key: entry
        for route in routes
        for method in route.methods
        for area in ROUTE_AREAS
        for entry in (CoverageEntry(route=route.url or "/", method=method, area=area),)
    }
    return CoverageLedger(target=target, entries=tuple(entries.values()))
