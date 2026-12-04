from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.benchmark.models import BenchmarkMetric, BenchmarkReport, BenchmarkSuite, KnownVulnerability
from bearscan.benchmark.runner import load_benchmark_suite, run_benchmark, write_benchmark_report
from bearscan.core.models import Finding, Review
from bearscan.core.run import ScanRun
from bearscan.core.severity import Severity, Verdict

START = datetime(2026, 12, 3, tzinfo=UTC)
LOGIN = KnownVulnerability(component="/login", cwe="CWE-89")
SEARCH = KnownVulnerability(component="/search", cwe="CWE-79")


def finding(path: str, cwe: str, verdict: Verdict | None = None) -> Finding:
    issue = UrlIssue("zap", "1", "title", Severity.HIGH, "detail", "fix", cwe=cwe)
    review = verdict and Review(
        verdict=verdict, confidence=0.9, rationale="", counterevidence="", fix="", reviewer="fake"
    )
    return build_url_finding(path, issue).model_copy(update={"review": review})


def scan(*findings: Finding, seconds: int = 60, reviewed: int = 0, cost: float | None = None) -> ScanRun:
    return ScanRun(
        run_id="20261203T000000Z-abcdef",
        tool_version="0.7.0",
        target="app",
        started_at=START,
        finished_at=START + timedelta(seconds=seconds),
        files_scanned=1,
        files_skipped=0,
        coverage="complete",
        findings=findings,
        reviewer=None,
        reviewed=reviewed,
        review_cost_usd=cost,
        notes=(),
    )


def failed(report: BenchmarkReport) -> list[BenchmarkMetric]:
    return [result.metric for result in report.results if not result.passed]


def test_should_pass_when_every_known_vulnerability_is_found() -> None:
    suite = BenchmarkSuite(name="shop", known_vulnerabilities=(LOGIN, SEARCH))

    report = run_benchmark(suite, scan(finding("/login", "CWE-89"), finding("/search", "CWE-79")))

    assert report.passed
    assert report.tool_version == "0.7.0"


def test_should_fail_when_nothing_is_detected_even_if_the_run_is_fast_and_cheap() -> None:
    suite = BenchmarkSuite(name="shop", known_vulnerabilities=(LOGIN,), max_cost_usd=1.0)

    report = run_benchmark(suite, scan(finding("/other", "CWE-89"), cost=0.1))

    assert not report.passed
    assert failed(report) == [BenchmarkMetric.DETECTION_RATE]


def test_should_count_one_finding_for_only_one_known_vulnerability() -> None:
    suite = BenchmarkSuite(name="shop", known_vulnerabilities=(LOGIN, LOGIN))

    report = run_benchmark(suite, scan(finding("/login", "CWE-89")))

    assert report.results[0].actual == 0.5


def test_should_not_count_a_finding_the_reviewer_dismissed() -> None:
    suite = BenchmarkSuite(name="shop", known_vulnerabilities=(LOGIN,))

    report = run_benchmark(suite, scan(finding("/login", "CWE-89", Verdict.FALSE_POSITIVE), reviewed=1))

    assert failed(report) == [BenchmarkMetric.DETECTION_RATE, BenchmarkMetric.FALSE_POSITIVE_RATE]


def test_should_fail_when_the_run_is_slower_or_costlier_than_allowed() -> None:
    suite = BenchmarkSuite(name="shop", known_vulnerabilities=(LOGIN,), max_runtime_s=30, max_cost_usd=1.0)

    report = run_benchmark(suite, scan(finding("/login", "CWE-89"), seconds=31, cost=1.01))

    assert failed(report) == [BenchmarkMetric.RUNTIME_S, BenchmarkMetric.COST_USD]


def test_should_round_trip_suite_and_report_files(tmp_path: Path) -> None:
    suite = BenchmarkSuite(name="shop", known_vulnerabilities=(LOGIN,))
    (tmp_path / "suite.json").write_text(suite.model_dump_json(), encoding="utf-8")
    report = run_benchmark(load_benchmark_suite(tmp_path / "suite.json"), scan())

    write_benchmark_report(report, tmp_path / "report.json")

    assert BenchmarkReport.model_validate_json((tmp_path / "report.json").read_bytes()) == report


def test_should_fail_instead_of_inventing_a_suite_when_the_file_is_missing_or_empty(tmp_path: Path) -> None:
    (tmp_path / "empty.json").write_text('{"name": "shop", "known_vulnerabilities": []}', encoding="utf-8")

    with pytest.raises(FileNotFoundError):
        load_benchmark_suite(tmp_path / "typo.json")
    with pytest.raises(ValueError, match="known_vulnerabilities"):
        load_benchmark_suite(tmp_path / "empty.json")
