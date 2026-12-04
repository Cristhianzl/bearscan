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
from bearscan.agents.planner_worker import AgentLimits, PlannerWorker, pages_in_scope
from bearscan.agents.reviewer import DEFAULT_BATCH_SIZE, DEFAULT_MAX_FINDINGS, ReviewerAgent, ReviewOutcome
from bearscan.analysis.deep import MAX_WORKERS, DeepOutcome, run_deep_analysis
from bearscan.analysis.findings import RULE_PREFIX as DEEP_RULE_PREFIX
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
LOCAL_BATCH_SIZE = 5
# Why: 3.7 characters per token measured on real Python code with a Qwen tokenizer; 3.0 leaves room for denser
# text, and the reserve covers the model's reasoning plus its JSON answer.
CHARS_PER_TOKEN = 3.0
ANSWER_RESERVE_TOKENS = 8_192
NO_URL_TOOLS_NOTE = (
    "No external URL tool ran: install testssl.sh, sslscan, whatweb, or nuclei for TLS and exposure checks."
)
WebChecks = Callable[[str, Callable[[str], None]], WebReport]


class AuditObserver(Protocol):
    def stage(self, message: str) -> None: ...

    def review_progress(self, done: int, total: int) -> None: ...

    def warning(self, message: str) -> None: ...


@dataclass(frozen=True)
class CallProfile:
    batch_size: int = DEFAULT_BATCH_SIZE
    workers: int = MAX_WORKERS
    max_prompt_chars: int | None = None


def local_profile(context_tokens: int | None) -> CallProfile:
    """Small batches, one request at a time, and prompts sized to the window a local server reported."""
    budget = (
        None if context_tokens is None else int((context_tokens - ANSWER_RESERVE_TOKENS) * CHARS_PER_TOKEN)
    )
    return CallProfile(batch_size=LOCAL_BATCH_SIZE, workers=1, max_prompt_chars=budget)


@dataclass(frozen=True)
class AuditOptions:
    root: Path
    provider: LLMProvider | None
    max_review: int = DEFAULT_MAX_FINDINGS
    toolbox: Toolbox = field(default_factory=Toolbox)
    ignore_file: Path | None = None
    deep_budget: int = 0
    profile: CallProfile = field(default_factory=CallProfile)


def run_code_audit(options: AuditOptions, observer: AuditObserver) -> ScanRun:
    started = datetime.now(UTC)
    observer.stage(f"Scanning {options.root}")
    rules = load_rules()
    scan = scan_path(options.root, rules)
    tools = run_adapters(
        CODE_ADAPTERS, str(options.root), options.toolbox, observer, EvidenceReader(options.root, rules)
    )
    run = ScanRun(
        run_id=_run_id(started),
        tool_version=__version__,
        target=str(options.root),
        started_at=started,
        finished_at=datetime.now(UTC),
        files_scanned=scan.files_scanned,
        files_skipped=scan.files_skipped,
        coverage="partial" if scan.read_errors else "complete",
        findings=(*scan.findings, *tools.findings),
        reviewer=None,
        reviewed=0,
        review_cost_usd=None,
        notes=scan.notes + tools.notes,
        tools=tools.statuses,
    )
    return finish_code_run(run, options, observer)


def finish_code_run(run: ScanRun, options: AuditOptions, observer: AuditObserver) -> ScanRun:
    deep = analyze_deep(options.root, options.provider, options.deep_budget, observer, options.profile)
    combined = merge_findings(refine_findings([*run.findings, *(deep.findings if deep else ())]))
    findings, ignore_notes = suppress_findings(combined, options.ignore_file or options.root / IGNORE_FILE)
    review = review_findings(
        findings, options.provider, options.max_review, observer, options.profile.batch_size
    )
    deep_ran = deep is not None and deep.status.state == "ran" and options.provider is not None
    return run.model_copy(
        update={
            "findings": review.findings,
            "reviewer": review.reviewer or (options.provider.name if deep_ran and options.provider else None),
            "reviewed": review.reviewed,
            "review_cost_usd": _sum_costs(review.cost_usd, deep.cost_usd if deep else None),
            "notes": (*run.notes, *(deep.notes if deep else ()), *ignore_notes, *review.notes),
            "tools": (*run.tools, *((deep.status,) if deep else ())),
            "review_error": review.error,
            "finished_at": datetime.now(UTC),
        }
    )


def analyze_deep(
    root: Path,
    provider: LLMProvider | None,
    budget: int,
    observer: AuditObserver,
    profile: CallProfile | None = None,
) -> DeepOutcome | None:
    if provider is None or budget <= 0:
        return None
    profile = profile or CallProfile()
    outcome = run_deep_analysis(
        root,
        provider,
        load_rules(),
        budget,
        observer.stage,
        workers=profile.workers,
        max_prompt_chars=profile.max_prompt_chars,
    )
    if outcome.status.state == "failed":
        observer.warning(f"Deep analysis skipped: {outcome.status.detail}")
    return outcome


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


def run_agent_scan(
    target: str,
    provider: LLMProvider,
    observer: AuditObserver,
    limits: AgentLimits,
    toolbox: Toolbox | None = None,
    ignore_file: Path | None = None,
) -> ScanRun:
    """The normal URL audit, then more checks on the pages it mapped, planned by an LLM."""
    toolbox = toolbox or Toolbox()
    mapped: list[str] = []

    def checks(url: str, stage: Callable[[str], None]) -> WebReport:
        report = run_web_checks(url, stage)
        mapped.extend(report.pages)
        return report

    run = run_url_audit(target, observer, toolbox, ignore_file, checks)
    pages = pages_in_scope(target, mapped)
    done = [(status.name, pages[0]) for status in run.tools if status.state == "ran"]
    agent = PlannerWorker(provider, toolbox, observer, limits).run(pages, done, run.findings)
    findings, ignore_notes = suppress_findings(agent.findings, ignore_file or Path(IGNORE_FILE))
    return run.model_copy(
        update={
            "findings": merge_findings([*run.findings, *findings]),
            "review_cost_usd": _sum_costs(*agent.costs),
            "notes": tuple(dict.fromkeys((*run.notes, *agent.notes, *ignore_notes))),
            "tools": (*run.tools, agent.status),
            "coverage": run.coverage if agent.status.state == "ran" else "partial",
            "finished_at": datetime.now(UTC),
        }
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
    findings: Sequence[Finding],
    provider: LLMProvider | None,
    max_review: int,
    observer: AuditObserver,
    batch_size: int = DEFAULT_BATCH_SIZE,
) -> ReviewOutcome:
    # Why: a CVE in a lockfile has no code context to judge, suppressed findings were already decided, and
    # deep-analysis findings arrive with their own verdict and counterevidence.
    skipped = [f for f in findings if _not_reviewable(f)]
    # Why: application code is reviewed first, so tests, migrations, and docs never use up the review budget.
    reviewable = sorted(
        (f for f in findings if not _not_reviewable(f)),
        key=lambda f: (f.file_role != "code", f.severity.rank),
    )
    if provider is None or not reviewable:
        return ReviewOutcome(merge_findings(findings), None, 0, None, ())
    observer.stage(f"Reviewing {min(len(reviewable), max_review)} findings with {provider.name}")
    agent = ReviewerAgent(provider, max_findings=max_review, batch_size=batch_size)
    try:
        outcome = agent.review(reviewable, observer.review_progress)
    except LLMUnavailableError as exc:
        observer.warning(f"Review skipped: {exc}")
        notes = (f"Review skipped: {exc}",)
        return ReviewOutcome(merge_findings(findings), None, 0, None, notes, str(exc))
    return replace(outcome, findings=merge_findings([*outcome.findings, *skipped]))


def _not_reviewable(finding: Finding) -> bool:
    deep = finding.rule_id.startswith(DEEP_RULE_PREFIX)
    return deep or finding.suppressed or finding.category == DEPENDENCY_CATEGORY


def _sum_costs(*costs: float | None) -> float | None:
    known = [cost for cost in costs if cost is not None]
    return sum(known) if known else None


def _run_id(started: datetime) -> str:
    return f"{started:%Y%m%dT%H%M%SZ}-{secrets.token_hex(RUN_ID_SUFFIX_BYTES)}"
