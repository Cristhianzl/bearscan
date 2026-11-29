import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from bearscan import __version__
from bearscan.adapters.execution import Toolbox, run_adapters
from bearscan.adapters.osv import DEPENDENCY_CATEGORY
from bearscan.adapters.registry import CODE_ADAPTERS, URL_ADAPTERS
from bearscan.agents.reviewer import DEFAULT_MAX_FINDINGS, ReviewerAgent, ReviewOutcome
from bearscan.checks.engine import merge_findings, scan_path
from bearscan.checks.refine import refine_findings
from bearscan.checks.rules import load_rules
from bearscan.checks.sources import EvidenceReader
from bearscan.core.ignore import IGNORE_FILE, apply_ignore, load_ignore_file
from bearscan.core.models import Finding
from bearscan.core.run import ScanRun
from bearscan.llm.base import LLMProvider
from bearscan.llm.errors import LLMUnavailableError
from bearscan.web.checks import WebReport, run_web_checks

RUN_ID_SUFFIX_BYTES = 3
NO_URL_TOOLS_NOTE = (
    "No external URL tool ran: install testssl.sh, sslscan, whatweb, or nuclei for TLS and exposure checks."
)
WebChecks = Callable[[str, Callable[[str], None]], WebReport]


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
    ignore_file: Path | None = None


def run_code_audit(options: AuditOptions, observer: AuditObserver) -> ScanRun:
    started = datetime.now(UTC)
    observer.stage(f"Scanning {options.root}")
    rules = load_rules()
    scan = scan_path(options.root, rules)
    tools = run_adapters(
        CODE_ADAPTERS, str(options.root), options.toolbox, observer, EvidenceReader(options.root, rules)
    )
    refined = merge_findings(refine_findings([*scan.findings, *tools.findings]))
    findings, ignore_notes = suppress_findings(refined, options.ignore_file or options.root / IGNORE_FILE)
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
        notes=scan.notes + tools.notes + ignore_notes + review.notes,
        tools=tools.statuses,
    )


def run_url_audit(
    target: str,
    observer: AuditObserver,
    toolbox: Toolbox | None = None,
    ignore_file: Path | None = None,
    web_checks: WebChecks | None = None,
) -> ScanRun:
    started = datetime.now(UTC)
    observer.stage(f"Checking {target}")
    web = (web_checks or run_web_checks)(target, observer.stage)
    tools = run_adapters(URL_ADAPTERS, target, toolbox or Toolbox(), observer)
    merged = merge_findings([*web.findings, *tools.findings])
    findings, ignore_notes = suppress_findings(merged, ignore_file or Path(IGNORE_FILE))
    statuses = (web.browser, *tools.statuses)
    ran = any(status.state == "ran" for status in tools.statuses)
    complete = all(status.state in ("ran", "skipped") for status in statuses)
    notes = (*web.notes, *tools.notes, *(() if ran else (NO_URL_TOOLS_NOTE,)))
    return ScanRun(
        run_id=_run_id(started),
        tool_version=__version__,
        target=target,
        started_at=started,
        finished_at=datetime.now(UTC),
        files_scanned=0,
        files_skipped=0,
        coverage="complete" if complete else "partial",
        findings=tuple(findings),
        reviewer=None,
        reviewed=0,
        review_cost_usd=None,
        notes=(*notes, *ignore_notes),
        kind="url",
        tools=statuses,
    )


def suppress_findings(
    findings: Sequence[Finding], ignore_path: Path
) -> tuple[list[Finding], tuple[str, ...]]:
    ignore = load_ignore_file(ignore_path)
    marked = apply_ignore(findings, ignore)
    count = sum(
        after.suppressed and not before.suppressed for before, after in zip(findings, marked, strict=True)
    )
    summary = (f"{count} findings suppressed by {ignore_path.name}.",) if count else ()
    return marked, (*ignore.problems, *summary)


def review_findings(
    findings: Sequence[Finding], provider: LLMProvider | None, max_review: int, observer: AuditObserver
) -> ReviewOutcome:
    # Why: a CVE in a lockfile has no code context to judge, and suppressed findings were already decided.
    skipped = [f for f in findings if f.category == DEPENDENCY_CATEGORY or f.suppressed]
    # Why: application code is reviewed first, so tests, migrations, and docs never use up the review budget.
    reviewable = sorted(
        (f for f in findings if f.category != DEPENDENCY_CATEGORY and not f.suppressed),
        key=lambda f: (f.file_role != "code", f.severity.rank),
    )
    if provider is None or not reviewable:
        return ReviewOutcome(merge_findings(findings), None, 0, None, ())
    observer.stage(f"Reviewing {min(len(reviewable), max_review)} findings with {provider.name}")
    agent = ReviewerAgent(provider, max_findings=max_review)
    try:
        outcome = agent.review(reviewable, observer.review_progress)
    except LLMUnavailableError as exc:
        observer.warning(f"Review skipped: {exc}")
        return ReviewOutcome(merge_findings(findings), None, 0, None, (f"Review skipped: {exc}",))
    return replace(outcome, findings=merge_findings([*outcome.findings, *skipped]))


def _run_id(started: datetime) -> str:
    return f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(RUN_ID_SUFFIX_BYTES)}"
