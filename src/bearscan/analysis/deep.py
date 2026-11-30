import re
import secrets
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, ValidationError

from bearscan.analysis.codemap import build_code_map
from bearscan.analysis.findings import MIN_CONFIDENCE, DeepAnswer, DeepItem, TriageAnswer, ground, to_finding
from bearscan.analysis.prompts import (
    DEEP_SCHEMA,
    DEEP_SYSTEM_PROMPT,
    MAX_NEEDED_FILES,
    MAX_TRIAGE_PICKS,
    TRIAGE_SCHEMA,
    TRIAGE_SYSTEM_PROMPT,
    build_deep_prompt,
    build_triage_prompt,
)
from bearscan.analysis.units import ReviewUnit, build_units, render_lines, triage_rows
from bearscan.checks.files import collect_files
from bearscan.checks.rules import Rule
from bearscan.checks.sources import EvidenceReader
from bearscan.core.models import Finding
from bearscan.core.run import ToolStatus
from bearscan.llm.base import JsonObject, LLMProvider, StructuredRequest
from bearscan.llm.errors import LLMError, LLMUnavailableError

TOOL_NAME = "deep-analysis"
DEFAULT_BUDGET = 20
MAX_WORKERS = 4
NONCE_BYTES = 6
TRIAGE_SHARE = 4
NOTHING_TO_REVIEW = "No web routes or authentication modules were found."
# Why: the model may only pull more source code, never configuration or credential files.
SENDABLE_SUFFIXES = frozenset(
    {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".java", ".kt", ".php", ".cs", ".rs"}
)
SECRET_NAME = re.compile(r"^\.env|\.(pem|key|p12|pfx|jks)$|^id_(rsa|ed25519|ecdsa)|credential|secret", re.I)
Stage = Callable[[str], None]


@dataclass(frozen=True)
class DeepOutcome:
    findings: tuple[Finding, ...]
    status: ToolStatus
    cost_usd: float | None
    notes: tuple[str, ...]


def run_deep_analysis(
    root: Path,
    provider: LLMProvider,
    rules: Sequence[Rule],
    budget: int = DEFAULT_BUDGET,
    stage: Stage | None = None,
    *,
    workers: int = MAX_WORKERS,
    max_prompt_chars: int | None = None,
) -> DeepOutcome:
    stage = stage or _quiet
    inventory = collect_files(root)
    reader = EvidenceReader(root, rules)
    code_map = build_code_map(root, inventory.files)
    if not code_map.routes and not code_map.sensitive_files:
        return DeepOutcome(
            (), ToolStatus(name=TOOL_NAME, state="skipped", detail=NOTHING_TO_REVIEW), None, ()
        )
    known = {p.relative_to(root).as_posix() for p in inventory.files}
    session = _Session(provider, reader, known, stage, workers, max_prompt_chars)
    try:
        stage(f"Mapping {len(code_map.routes)} routes for review")
        boosted = session.triage(triage_rows(code_map, reader.source), max(1, budget // TRIAGE_SHARE))
        units = build_units(code_map, reader.source, boosted)
        selected = units[: max(0, budget - session.calls)]
        findings = merge_same_line(session.review(selected))
    except LLMUnavailableError as exc:
        status = ToolStatus(name=TOOL_NAME, state="failed", detail=str(exc))
        return DeepOutcome((), status, session.cost, (f"Deep analysis skipped: {exc}",))
    detail = (
        f"{len(code_map.routes)} routes mapped, {len(selected)} of {len(units)} review units analyzed, "
        f"{session.calls} LLM calls"
    )
    notes = session.summary(len(findings), len(units) - len(selected))
    status = ToolStatus(name=TOOL_NAME, state="ran", findings=len(findings), detail=detail)
    return DeepOutcome(tuple(findings), status, session.cost, notes)


class _Session:
    def __init__(
        self,
        provider: LLMProvider,
        reader: EvidenceReader,
        known: set[str],
        stage: Stage,
        workers: int,
        max_prompt_chars: int | None,
    ) -> None:
        self._provider = provider
        self._reader = reader
        self._known = known
        self._stage = stage
        self._workers = workers
        self._max_prompt_chars = max_prompt_chars
        self._lock = threading.Lock()
        self.calls = 0
        self.cost: float | None = None
        self._notes: list[str] = []
        self._unmatched = 0
        self._unsure = 0

    def triage(self, chunks: Sequence[Sequence[Sequence[str]]], limit: int) -> set[tuple[str, int]]:
        boosted: set[tuple[str, int]] = set()
        for chunk in chunks[:limit]:
            prompt = build_triage_prompt(chunk, secrets.token_hex(NONCE_BYTES))
            request = StructuredRequest(system=TRIAGE_SYSTEM_PROMPT, prompt=prompt, json_schema=TRIAGE_SCHEMA)
            answer = self._ask(request, TriageAnswer, "route triage")
            for pick in answer.routes[:MAX_TRIAGE_PICKS] if answer else ():
                file, _, line = pick.ref.strip().rpartition(":")
                if line.isdigit():
                    boosted.add((file, int(line)))
        return boosted

    def review(self, units: Sequence[ReviewUnit]) -> list[Finding]:
        findings: list[Finding] = []
        with ThreadPoolExecutor(max_workers=self._workers) as pool:
            futures: dict[Future[list[Finding]], ReviewUnit] = {pool.submit(self._unit, u): u for u in units}
            for done, future in enumerate(as_completed(futures), start=1):
                self._stage(f"Deep analysis {done}/{len(units)}: {futures[future].title}")
                try:
                    findings.extend(future.result())
                except LLMUnavailableError:
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise
        return findings

    def summary(self, found: int, skipped: int) -> tuple[str, ...]:
        notes = list(self._notes)
        if self._unmatched:
            notes.append(
                f"Deep analysis discarded {self._unmatched} answers whose quoted line did not match the code."
            )
        if self._unsure:
            notes.append(
                f"Deep analysis dropped {self._unsure} answers below {MIN_CONFIDENCE:.0%} confidence."
            )
        if skipped > 0:
            notes.append(
                f"{skipped} lower-priority review units were not analyzed; raise --deep-budget to cover them."
            )
        return tuple(notes)

    def _unit(self, unit: ReviewUnit) -> list[Finding]:
        request = self._deep_request(unit, ())
        answer = self._ask(request, DeepAnswer, unit.title)
        if answer is None:
            return []
        allowed = set(unit.files)
        sections, extra = self._extra_files(
            answer.need_files, allowed, len(request.system) + len(request.prompt)
        )
        if sections:
            final = self._ask(self._deep_request(unit, sections), DeepAnswer, unit.title)
            answer = final if final is not None else answer
            allowed |= extra
        return [finding for item in answer.findings if (finding := self._accept(item, allowed)) is not None]

    def _deep_request(self, unit: ReviewUnit, extra: Sequence[str]) -> StructuredRequest:
        prompt = build_deep_prompt(unit.title, unit.body, secrets.token_hex(NONCE_BYTES), extra)
        return StructuredRequest(system=DEEP_SYSTEM_PROMPT, prompt=prompt, json_schema=DEEP_SCHEMA)

    def _extra_files(
        self, requested: Sequence[str], allowed: set[str], used_chars: int
    ) -> tuple[list[str], set[str]]:
        sections: list[str] = []
        files: set[str] = set()
        # Why: a local server has a fixed context window; requested files that would overflow it are left out.
        room = None if self._max_prompt_chars is None else self._max_prompt_chars - used_chars
        for raw in requested[:MAX_NEEDED_FILES]:
            path = PurePosixPath(raw.strip().removeprefix("./")).as_posix()
            # Why: only files listed for the scan (git-tracked when in git) and only inside the repository.
            if path in allowed or path not in self._known or not _sendable(path):
                continue
            source = self._reader.source(path)
            if source is None or not source.lines:
                continue
            section = render_lines(source, 1, len(source.lines), f"File {path}")
            if room is not None and len(section) > room:
                continue
            room = None if room is None else room - len(section)
            sections.append(section)
            files.add(path)
        return sections, files

    def _accept(self, item: DeepItem, allowed: set[str]) -> Finding | None:
        path = PurePosixPath(item.file.strip().removeprefix("./")).as_posix()
        source = self._reader.source(path) if path in allowed else None
        line = ground(source, item.line, item.quote) if source is not None else None
        with self._lock:
            if source is None or line is None:
                self._unmatched += 1
                return None
            if item.confidence < MIN_CONFIDENCE:
                self._unsure += 1
                return None
        return to_finding(item, source, line, f"{self._provider.name} (deep analysis)")

    def _ask[T: BaseModel](self, request: StructuredRequest, schema: type[T], label: str) -> T | None:
        try:
            response = self._provider.complete_json(request)
        except LLMUnavailableError:
            raise
        except LLMError as exc:
            self._note(f"Deep analysis of {label} failed: {exc}")
            return None
        with self._lock:
            self.calls += 1
            if response.cost_usd is not None:
                self.cost = (self.cost or 0.0) + response.cost_usd
        return _parse(schema, response.data, label, self._note)

    def _note(self, message: str) -> None:
        with self._lock:
            self._notes.append(message)


def _sendable(path: str) -> bool:
    pure = PurePosixPath(path)
    return pure.suffix.lower() in SENDABLE_SUFFIXES and not SECRET_NAME.search(pure.name)


def merge_same_line(findings: Sequence[Finding]) -> list[Finding]:
    # Why: one weak line often earns several answers (CWE-290 and CWE-348 for the same IP lookup).
    groups: dict[tuple[str, int], list[Finding]] = {}
    for finding in findings:
        groups.setdefault((finding.location.path, finding.location.line), []).append(finding)
    merged: list[Finding] = []
    for group in groups.values():
        ranked = sorted(group, key=lambda f: (f.severity.rank, -(f.review.confidence if f.review else 0.0)))
        others = tuple(dict.fromkeys(f"{f.rule_id}:{f.cwe}" for f in ranked[1:]))
        merged.append(ranked[0].model_copy(update={"related_rules": others}) if others else ranked[0])
    return merged


def _quiet(_: str) -> None:
    return None


def _parse[T: BaseModel](
    schema: type[T], data: JsonObject, label: str, note: Callable[[str], None]
) -> T | None:
    try:
        return schema.model_validate(data)
    except ValidationError as exc:
        note(f"Deep analysis of {label} returned an invalid answer ({exc.error_count()} errors).")
        return None
