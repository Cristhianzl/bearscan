import threading
import time
from pathlib import Path

import pytest
from support import AWS_KEY, NO_TOOLS, FakeProvider, write_tree
from test_analysis_map import FASTAPI_APP

from bearscan.agents.orchestrator import AuditOptions, run_code_audit
from bearscan.analysis import units
from bearscan.analysis.codemap import build_code_map
from bearscan.analysis.deep import merge_same_line, run_deep_analysis
from bearscan.analysis.findings import DeepItem, ground, to_finding
from bearscan.analysis.units import build_units
from bearscan.checks.builder import make_source
from bearscan.checks.files import collect_files
from bearscan.checks.rules import load_rules
from bearscan.checks.sources import EvidenceReader
from bearscan.core.severity import Severity, Verdict
from bearscan.llm.base import LLMResponse, StructuredRequest
from bearscan.llm.errors import LLMContextError, LLMResponseError, LLMUnavailableError

QUOTE = "    return await store.load(db, item_id)"


def item(**overrides: object) -> DeepItem:
    values: dict[str, object] = {
        "category": "access-control",
        "title": "Any user can read any item",
        "severity": "high",
        "cwe": "CWE-639",
        "file": "app/api/items.py",
        "line": 8,
        "quote": QUOTE,
        "rationale": "No ownership check.",
        "counterevidence": "store.load might filter by user.",
        "confidence": 0.85,
        "fix": "Filter by user.id.",
        "test": "as user B, GET /api/items/<A's item> returns 404",
    }
    values.update(overrides)
    return DeepItem.model_validate(values)


def deep_answer(*items: DeepItem, need: tuple[str, ...] = ()) -> LLMResponse:
    return LLMResponse(
        data={"findings": [i.model_dump() for i in items], "need_files": list(need)}, cost_usd=0.1
    )


ITEMS_UNIT = "Review unit: app/api/items.py routes."
FINAL_ROUND = "This is the final round"


def scripted(first: LLMResponse | None = None, final: LLMResponse | None = None) -> FakeProvider:
    # Why: units run in parallel, so answers are chosen by prompt content, never by call order.
    def answer(request: StructuredRequest) -> LLMResponse:
        if "routes" in request.json_schema["properties"]:  # type: ignore[operator]
            return LLMResponse(
                data={"routes": [{"ref": "app/api/items.py:6", "reason": "id"}]}, cost_usd=0.05
            )
        if final is not None and FINAL_ROUND in request.prompt:
            return final
        if first is not None and request.prompt.startswith(ITEMS_UNIT):
            return first
        return deep_answer()

    return FakeProvider(answer)


def test_should_ground_quotes_near_the_cited_line_or_unique_in_the_file() -> None:
    source = make_source("a = 1\nvalue = compute(x)\nb = 2\nother = compute(x)\n", "m.py", [])

    assert ground(source, 2, "value = compute(x)") == 2
    assert ground(source, 40, "other = compute(x)") == 4
    assert ground(source, 2, "compute(x)") == 2
    assert ground(source, 40, "compute(x)") is None
    assert ground(source, 2, "x)") is None


def test_should_label_findings_from_category_and_clamp_unsure_critical() -> None:
    source = make_source("\n" * 7 + QUOTE + "\n", "app/api/items.py", [])

    finding = to_finding(item(severity="critical", confidence=0.75, cwe="nonsense"), source, 8, "fake")
    ssrf = to_finding(item(category="ssrf", cwe="CWE-918", confidence=0.5), source, 8, "fake")

    assert (finding.severity, finding.cwe, finding.owasp) == (Severity.HIGH, "CWE-862", "A01:2025")
    assert finding.review is not None and finding.review.verdict is Verdict.TRUE_POSITIVE
    assert "Confirm with a test: as user B" in finding.remediation
    assert ssrf.review is not None and ssrf.review.verdict is Verdict.UNCERTAIN
    assert ssrf.standards == ("API7:2023",)


def test_should_mask_secrets_and_number_lines_in_review_units(tmp_path: Path) -> None:
    tree = dict(FASTAPI_APP)
    tree["app/services/store.py"] = (
        f'KEY = "{AWS_KEY}"\nasync def load(db, item_id):\n'
        f'    token = "{AWS_KEY}"\n    return db.get(item_id)\n'
    )
    root = write_tree(tmp_path, tree)
    reader = EvidenceReader(root, load_rules())

    built = build_units(build_code_map(root, collect_files(root).files), reader.source, set())

    body = "\n".join(unit.body for unit in built)
    assert AWS_KEY not in body
    assert "[redacted:20]" in body
    assert "    8 |     return await store.load(db, item_id)" in body


def test_should_split_route_units_when_they_exceed_the_size_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)
    reader = EvidenceReader(root, load_rules())
    monkeypatch.setattr(units, "MAX_UNIT_CHARS", 50)

    built = build_units(build_code_map(root, collect_files(root).files), reader.source, set())

    titles = [unit.title for unit in built if unit.title.startswith("app/api/items.py")]
    assert titles == ["app/api/items.py routes", "app/api/items.py routes (continued)"]


def test_should_keep_grounded_findings_and_count_the_rest(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)
    answer = deep_answer(
        item(),
        item(quote="this line does not exist anywhere"),
        item(confidence=0.2, title="unsure"),
        item(file="../outside.py"),
    )

    outcome = run_deep_analysis(root, scripted(answer), load_rules(), budget=3)

    assert [f.title for f in outcome.findings] == ["Any user can read any item"]
    assert outcome.status.state == "ran"
    assert outcome.cost_usd == pytest.approx(0.05 + 0.1 * 2, abs=0.11)
    assert any("discarded 2 answers" in note for note in outcome.notes)
    assert any("dropped 1 answers below 40%" in note for note in outcome.notes)


def test_should_send_requested_source_files_but_never_secret_or_config_files(tmp_path: Path) -> None:
    tree = dict(FASTAPI_APP)
    tree[".env"] = "DATABASE_URL=postgres://u:p@db/prod\n"
    tree["config/settings.yaml"] = "debug: true\n"
    root = write_tree(tmp_path, tree)
    final = item(file="app/main.py", line=3, quote="app = FastAPI()", title="Final round")
    provider = scripted(deep_answer(need=("app/main.py", ".env", "config/settings.yaml")), deep_answer(final))

    outcome = run_deep_analysis(root, provider, load_rules(), budget=2)

    second = next(r.prompt for r in provider.requests if FINAL_ROUND in r.prompt)
    assert "File app/main.py" in second
    assert "postgres://" not in second and "debug: true" not in second
    assert [f.title for f in outcome.findings] == ["Final round"]


def test_should_report_failure_when_the_reviewer_is_unavailable(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)

    def unavailable(_: StructuredRequest) -> LLMResponse:
        raise LLMUnavailableError("Claude Code CLI not found on PATH.")

    outcome = run_deep_analysis(root, FakeProvider(unavailable), load_rules(), budget=3)

    assert (outcome.status.state, outcome.findings) == ("failed", ())
    assert outcome.notes == ("Deep analysis skipped: Claude Code CLI not found on PATH.",)


def test_should_note_failed_units_and_keep_going(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)

    def flaky(request: StructuredRequest) -> LLMResponse:
        raise LLMResponseError("timeout")

    outcome = run_deep_analysis(root, FakeProvider(flaky), load_rules(), budget=3)

    assert outcome.status.state == "ran"
    assert any("failed: timeout" in note for note in outcome.notes)


def test_should_skip_when_there_is_nothing_to_review(tmp_path: Path) -> None:
    root = write_tree(tmp_path, {"lib/math.py": "def add(a, b):\n    return a + b\n"})

    outcome = run_deep_analysis(root, scripted(), load_rules(), budget=3)

    assert outcome.status.state == "skipped"


def test_should_merge_answers_about_the_same_line() -> None:
    source = make_source("\n" * 7 + QUOTE + "\n", "app/api/items.py", [])
    high = to_finding(item(cwe="CWE-290", severity="high"), source, 8, "fake")
    low = to_finding(item(cwe="CWE-348", severity="low", category="authentication"), source, 8, "fake")

    [merged] = merge_same_line([low, high])

    assert (merged.cwe, merged.related_rules) == ("CWE-290", ("deep.authentication:CWE-348",))


def test_should_add_deep_findings_to_the_run_without_sending_them_to_the_reviewer(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)
    provider = scripted(deep_answer(item()))
    options = AuditOptions(root=root, provider=provider, toolbox=NO_TOOLS, deep_budget=3)

    run = run_code_audit(options, RecordingStage())

    deep = [f for f in run.findings if f.rule_id == "deep.access-control"]
    assert len(deep) == 1 and deep[0].review is not None
    assert run.tools[-1].name == "deep-analysis" and run.tools[-1].state == "ran"
    assert run.reviewer == "fake"
    assert not any(
        deep[0].id in request.prompt
        for request in provider.requests[1:]
        if "reviews" in request.json_schema["properties"]
    )  # type: ignore[operator]


def test_should_not_run_deep_analysis_without_a_budget(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)

    run = run_code_audit(AuditOptions(root=root, provider=scripted(), toolbox=NO_TOOLS), RecordingStage())

    assert all(status.name != "deep-analysis" for status in run.tools)


class RecordingStage:
    def __init__(self) -> None:
        self.stages: list[str] = []

    def stage(self, message: str) -> None:
        self.stages.append(message)

    def review_progress(self, done: int, total: int) -> None:
        return None

    def warning(self, message: str) -> None:
        self.stages.append(message)


def test_should_stop_deep_analysis_when_the_context_runs_out(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)
    message = (
        "llama.cpp ran out of context: request (14271 tokens) exceeds the available context size (8192)."
    )

    def overflow(_: StructuredRequest) -> LLMResponse:
        raise LLMContextError(message)

    provider = FakeProvider(overflow)
    outcome = run_deep_analysis(root, provider, load_rules(), budget=3)

    assert outcome.status.state == "failed"
    assert outcome.notes == (f"Deep analysis skipped: {message}",)
    assert len(provider.requests) == 1


def test_should_leave_out_requested_files_that_would_overflow_the_prompt_budget(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)
    provider = scripted(deep_answer(need=("app/main.py",)), deep_answer(item()))

    run_deep_analysis(root, provider, load_rules(), budget=2, max_prompt_chars=1)

    assert not any("File app/main.py" in r.prompt for r in provider.requests)


def test_should_send_one_request_at_a_time_with_one_worker(tmp_path: Path) -> None:
    root = write_tree(tmp_path, FASTAPI_APP)
    active: list[int] = []
    peak: list[int] = [0]
    lock = threading.Lock()
    inner = scripted(deep_answer(item()))

    def tracked(request: StructuredRequest) -> LLMResponse:
        with lock:
            active.append(1)
            peak[0] = max(peak[0], len(active))
        time.sleep(0.01)
        with lock:
            active.pop()
        return inner.complete_json(request)

    run_deep_analysis(root, FakeProvider(tracked), load_rules(), budget=5, workers=1)

    assert peak[0] == 1
