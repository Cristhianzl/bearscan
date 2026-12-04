import secrets
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, ValidationError

from bearscan.adapters import nuclei, whatweb, zap
from bearscan.adapters.base import Adapter
from bearscan.adapters.execution import Toolbox, ToolObserver, locate, run_adapters
from bearscan.agents.prompts import PLANNER_SYSTEM_PROMPT, build_plan_prompt, build_plan_schema
from bearscan.core.models import Finding
from bearscan.core.run import ToolStatus
from bearscan.llm.base import LLMProvider, StructuredRequest
from bearscan.llm.errors import LLMError, LLMResponseError
from bearscan.web.snapshot import same_origin

NONCE_BYTES = 6
MAX_PAGES = 60
DEFAULT_ROUNDS = 5
DEFAULT_CHECKS = 5
# Why: the model picks from this list and never names a program, an argument, or an address of its own.
AGENT_TOOLS = {
    nuclei.SPEC.name: (
        Adapter(nuclei.SPEC, nuclei.run_nuclei),
        "looks for exposed files and weak settings under the page's path",
    ),
    whatweb.SPEC.name: (
        Adapter(whatweb.SPEC, whatweb.run_whatweb),
        "reads which software and versions the page discloses",
    ),
    zap.SPEC.name: (
        Adapter(zap.SPEC, zap.run_zap),
        "follows links from the page and reads every response for weak settings; slow, so use it once",
    ),
}

Check = tuple[str, str]


class AgentName(StrEnum):
    PLANNER_WORKER = "planner-worker"


@dataclass(frozen=True)
class AgentLimits:
    rounds: int = DEFAULT_ROUNDS
    checks_per_round: int = DEFAULT_CHECKS


@dataclass(frozen=True)
class AgentOutcome:
    findings: tuple[Finding, ...]
    notes: tuple[str, ...]
    status: ToolStatus
    costs: tuple[float | None, ...] = ()


class PlannedCheck(BaseModel):
    model_config = ConfigDict(extra="ignore")

    tool: str
    page: int


class Plan(BaseModel):
    model_config = ConfigDict(extra="ignore")

    checks: list[PlannedCheck]


def pages_in_scope(target: str, urls: Sequence[str]) -> tuple[str, ...]:
    """The target first, then its own pages, without query strings (they can carry session tokens)."""
    pages = (_without_query(url) for url in (target, *urls) if same_origin(url, target))
    return tuple(dict.fromkeys(pages))[:MAX_PAGES]


def _without_query(url: str) -> str:
    parts = urlsplit(url)
    return parts._replace(path=parts.path or "/", query="", fragment="").geturl()


class PlannerWorker:
    """An LLM plans which scanner to run on which page; bearscan runs it and reports only what it found."""

    def __init__(
        self, provider: LLMProvider, toolbox: Toolbox, observer: ToolObserver, limits: AgentLimits
    ) -> None:
        self._provider = provider
        self._toolbox = toolbox
        self._observer = observer
        self._limits = limits
        self._tools = {
            name: tool for name, tool in AGENT_TOOLS.items() if locate(tool[0].spec, toolbox.which)
        }

    def run(self, pages: Sequence[str], done: Collection[Check], known: Sequence[Finding]) -> AgentOutcome:
        if not self._tools:
            detail = f"none of its tools is installed ({', '.join(AGENT_TOOLS)})"
            return AgentOutcome((), (), _status("skipped", detail=detail))
        finished = list(done)
        findings: list[Finding] = []
        notes: list[str] = []
        costs: list[float | None] = []
        for _ in range(self._limits.rounds):
            self._observer.stage("Planning the next checks")
            try:
                checks, cost = self._plan(pages, finished, [*known, *findings])
            except LLMError as exc:
                self._observer.warning(f"The agent stopped: {exc}")
                status = _status("failed", len(findings), str(exc))
                return AgentOutcome(tuple(findings), tuple(notes), status, tuple(costs))
            costs.append(cost)
            if not checks:
                break
            for tool, page in checks:
                report = run_adapters((self._tools[tool][0],), page, self._toolbox, self._observer)
                findings.extend(report.findings)
                notes.extend((_describe(page, report.statuses[0]), *report.notes))
            finished.extend(checks)
        status = _status("ran", len(findings), f"{len(finished) - len(done)} checks")
        return AgentOutcome(tuple(findings), tuple(notes), status, tuple(costs))

    def _plan(
        self, pages: Sequence[str], finished: Sequence[Check], findings: Sequence[Finding]
    ) -> tuple[list[Check], float | None]:
        tools = {name: purpose for name, (_, purpose) in self._tools.items()}
        limit = self._limits.checks_per_round
        request = StructuredRequest(
            system=PLANNER_SYSTEM_PROMPT,
            prompt=build_plan_prompt(tools, pages, finished, findings, limit, secrets.token_hex(NONCE_BYTES)),
            json_schema=build_plan_schema(list(tools)),
        )
        response = self._provider.complete_json(request)
        try:
            plan = Plan.model_validate(response.data)
        except ValidationError as exc:
            raise LLMResponseError(f"the plan could not be read ({exc.error_count()} errors)") from exc
        chosen = dict.fromkeys(
            (check.tool, pages[check.page - 1])
            for check in plan.checks
            if check.tool in self._tools and 1 <= check.page <= len(pages)
        )
        return [check for check in chosen if check not in finished][:limit], response.cost_usd


def _describe(page: str, status: ToolStatus) -> str:
    result = f"{status.findings} findings" if status.state == "ran" else f"{status.state}, {status.detail}"
    return f"Agent check: {status.name} on {page}: {result}"


def _status(state: str, findings: int = 0, detail: str = "") -> ToolStatus:
    return ToolStatus.model_validate(
        {"name": AgentName.PLANNER_WORKER.value, "state": state, "findings": findings, "detail": detail}
    )
