from enum import StrEnum

from pydantic import Field

from bearscan.core.models import FrozenModel


class BenchmarkMetric(StrEnum):
    DETECTION_RATE = "detection_rate"
    FALSE_POSITIVE_RATE = "false_positive_rate"
    RUNTIME_S = "runtime_s"
    COST_USD = "cost_usd"


class KnownVulnerability(FrozenModel):
    component: str = Field(min_length=1)
    cwe: str


class BenchmarkSuite(FrozenModel):
    name: str
    known_vulnerabilities: tuple[KnownVulnerability, ...] = Field(min_length=1)
    min_detection_rate: float = 0.8
    max_false_positive_rate: float = 0.3
    max_runtime_s: float = 300.0
    max_cost_usd: float | None = None


class BenchmarkResult(FrozenModel):
    metric: BenchmarkMetric
    actual: float
    expected: float
    passed: bool
    detail: str


class BenchmarkReport(FrozenModel):
    suite: str
    tool_version: str
    results: tuple[BenchmarkResult, ...]

    @property
    def passed(self) -> bool:
        return all(result.passed for result in self.results)
