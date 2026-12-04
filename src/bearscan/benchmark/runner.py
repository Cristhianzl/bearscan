from collections.abc import Iterator
from pathlib import Path

from bearscan.benchmark.models import (
    BenchmarkMetric,
    BenchmarkReport,
    BenchmarkResult,
    BenchmarkSuite,
)
from bearscan.core.run import ScanRun
from bearscan.core.severity import Verdict


def run_benchmark(suite: BenchmarkSuite, run: ScanRun) -> BenchmarkReport:
    return BenchmarkReport(
        suite=suite.name, tool_version=run.tool_version, results=tuple(_results(suite, run))
    )


def load_benchmark_suite(path: Path) -> BenchmarkSuite:
    return BenchmarkSuite.model_validate_json(path.read_text(encoding="utf-8"))


def write_benchmark_report(report: BenchmarkReport, path: Path) -> None:
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")


def _results(suite: BenchmarkSuite, run: ScanRun) -> Iterator[BenchmarkResult]:
    detected, known = _count_detected(suite, run), len(suite.known_vulnerabilities)
    yield BenchmarkResult(
        metric=BenchmarkMetric.DETECTION_RATE,
        actual=detected / known,
        expected=suite.min_detection_rate,
        passed=detected / known >= suite.min_detection_rate,
        detail=f"Detected {detected} of {known} known vulnerabilities.",
    )
    if run.reviewed:
        dismissed = sum(
            finding.review is not None and finding.review.verdict is Verdict.FALSE_POSITIVE
            for finding in run.findings
        )
        detail = f"The reviewer dismissed {dismissed} of {run.reviewed} findings."
        yield _at_most(
            BenchmarkMetric.FALSE_POSITIVE_RATE,
            dismissed / run.reviewed,
            suite.max_false_positive_rate,
            detail,
        )
    runtime = (run.finished_at - run.started_at).total_seconds()
    yield _at_most(BenchmarkMetric.RUNTIME_S, runtime, suite.max_runtime_s, f"Took {runtime:.0f}s.")
    if suite.max_cost_usd is not None and run.review_cost_usd is not None:
        cost = run.review_cost_usd
        yield _at_most(BenchmarkMetric.COST_USD, cost, suite.max_cost_usd, f"Cost ${cost:.2f}.")


def _at_most(metric: BenchmarkMetric, actual: float, limit: float, detail: str) -> BenchmarkResult:
    return BenchmarkResult(
        metric=metric, actual=actual, expected=limit, passed=actual <= limit, detail=detail
    )


def _count_detected(suite: BenchmarkSuite, run: ScanRun) -> int:
    # Why: one finding may prove only one known vulnerability, or a single noisy hit would score several.
    available = [finding for finding in run.findings if finding.actionable]
    detected = 0
    for known in suite.known_vulnerabilities:
        for finding in available:
            if finding.cwe == known.cwe and known.component in finding.location.path:
                available.remove(finding)
                detected += 1
                break
    return detected
