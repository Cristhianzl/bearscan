import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from bearscan import __version__
from bearscan.adapters.execution import Toolbox, run_adapters
from bearscan.adapters.osv import DEPENDENCY_CATEGORY
from bearscan.adapters.registry import CODE_ADAPTERS, URL_ADAPTERS
from bearscan.adapters.semgrep import CODE_CATEGORY
from bearscan.agents.reviewer import DEFAULT_MAX_FINDINGS, ReviewerAgent, ReviewOutcome
from bearscan.checks.engine import merge_findings, scan_path
from bearscan.checks.rules import load_rules
from bearscan.checks.sources import EvidenceReader
from bearscan.core.models import Finding
from bearscan.core.run import ScanRun
from bearscan.llm.base import LLMProvider
from bearscan.llm.errors import LLMUnavailableError

RUN_ID_SUFFIX_BYTES = 3
NO_URL_TOOLS_NOTE = "No URL check ran: install testssl.sh, sslscan, or whatweb to check a URL."


class AuditObserver(Protocol):
    def stage(self, message: str) -> None: ...

    def review_progress(self, done: int, total: int) -> None: ...

    def warning(self, message: str) -> None: ...


@dataclass(frozen=True)
class AuditOptions:
    root: Path
    provider: LLMProvider | None
    max_review: int = DEFAULT_MAX_FINDINGS
    toolbox: Toolbox = field(default_factory=Toolbox)


def run_code_audit(options: AuditOptions, observer: AuditObserver) -> ScanRun:
    started = datetime.now(UTC)
    observer.stage(f"Scanning {options.root}")
    rules = load_rules()
    scan = scan_path(options.root, rules)
    tools = run_adapters(
        CODE_ADAPTERS, str(options.root), options.toolbox, observer, EvidenceReader(options.root, rules)
    )
    findings = merge_findings([*scan.findings, *_without_overlaps(scan.findings, tools.findings)])
    review = review_findings(findings, options.provider, options.max_review, observer)
    return ScanRun(
        run_id=_run_id(started),
        tool_version=__version__,
        target=str(options.root),
        started_at=started,
        finished_at=datetime.now(UTC),
        files_scanned=scan.files_scanned,
        files_skipped=scan.files_skipped,
        coverage="partial" if scan.read_errors else "complete",
        findings=review.findings,
        reviewer=review.reviewer,
        reviewed=review.reviewed,
        review_cost_usd=review.cost_usd,
        notes=scan.notes + tools.notes + review.notes,
        tools=tools.statuses,
    )


def run_url_audit(target: str, observer: AuditObserver, toolbox: Toolbox | None = None) -> ScanRun:
    started = datetime.now(UTC)
    observer.stage(f"Checking {target}")
    tools = run_adapters(URL_ADAPTERS, target, toolbox or Toolbox(), observer)
    ran = any(status.state == "ran" for status in tools.statuses)
    complete = all(status.state in ("ran", "skipped") for status in tools.statuses)
    return ScanRun(
        run_id=_run_id(started),
        tool_version=__version__,
        target=target,
        started_at=started,
        finished_at=datetime.now(UTC),
        files_scanned=0,
        files_skipped=0,
        coverage="complete" if complete else "partial",
        findings=merge_findings(tools.findings),
        reviewer=None,
        reviewed=0,
        review_cost_usd=None,
        notes=tools.notes if ran else (*tools.notes, NO_URL_TOOLS_NOTE),
        kind="url",
        tools=tools.statuses,
    )


def _run_id(started: datetime) -> str:
    return f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(RUN_ID_SUFFIX_BYTES)}"


def _without_overlaps(native: Sequence[Finding], extra: Sequence[Finding]) -> list[Finding]:
    # Why: semgrep often flags the same sink as a built-in rule, whose finding has the tuned remediation.
    seen = {(finding.location.path, finding.location.line, finding.cwe) for finding in native}
    return [
        finding
        for finding in extra
        if finding.category != CODE_CATEGORY
        or (finding.location.path, finding.location.line, finding.cwe) not in seen
    ]


def review_findings(
    findings: Sequence[Finding], provider: LLMProvider | None, max_review: int, observer: AuditObserver
) -> ReviewOutcome:
    # Why: a CVE in a lockfile has no code context for the reviewer to judge, so it skips the LLM.
    dependencies = [finding for finding in findings if finding.category == DEPENDENCY_CATEGORY]
    reviewable = [finding for finding in findings if finding.category != DEPENDENCY_CATEGORY]
    if provider is None or not reviewable:
        return ReviewOutcome(merge_findings(findings), None, 0, None, ())
    observer.stage(f"Reviewing {min(len(reviewable), max_review)} findings with {provider.name}")
    agent = ReviewerAgent(provider, max_findings=max_review)
    try:
        outcome = agent.review(reviewable, observer.review_progress)
    except LLMUnavailableError as exc:
        observer.warning(f"Review skipped: {exc}")
        return ReviewOutcome(merge_findings(findings), None, 0, None, (f"Review skipped: {exc}",))
    return replace(outcome, findings=merge_findings([*outcome.findings, *dependencies]))
