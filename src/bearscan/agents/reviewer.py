import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from bearscan.agents.prompts import REVIEW_SCHEMA, REVIEWER_SYSTEM_PROMPT, build_review_prompt
from bearscan.core.models import Finding, Review
from bearscan.core.severity import Verdict
from bearscan.llm.base import JsonObject, LLMProvider, StructuredRequest
from bearscan.llm.errors import LLMError, LLMUnavailableError

DEFAULT_BATCH_SIZE = 20
DEFAULT_MAX_FINDINGS = 60
NONCE_BYTES = 6
MAX_ECHOED_ID_CHARS = 40

ProgressCallback = Callable[[int, int], None]


class ReviewItem(BaseModel):
    model_config = ConfigDict(extra="ignore")

    finding_id: str
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = ""
    counterevidence: str = ""
    fix: str = ""


class ReviewBatch(BaseModel):
    model_config = ConfigDict(extra="ignore")

    reviews: list[ReviewItem]


@dataclass(frozen=True)
class ReviewOutcome:
    findings: tuple[Finding, ...]
    reviewer: str | None
    reviewed: int
    cost_usd: float | None
    notes: tuple[str, ...]
    error: str | None = None


class ReviewerAgent:
    def __init__(
        self,
        provider: LLMProvider,
        *,
        batch_size: int = DEFAULT_BATCH_SIZE,
        max_findings: int = DEFAULT_MAX_FINDINGS,
    ) -> None:
        self._provider = provider
        self._batch_size = batch_size
        self._max_findings = max_findings

    def review(
        self, findings: Sequence[Finding], on_progress: ProgressCallback | None = None
    ) -> ReviewOutcome:
        selected = list(findings[: self._max_findings])
        batches = [selected[i : i + self._batch_size] for i in range(0, len(selected), self._batch_size)]
        reviews: dict[str, Review] = {}
        notes: list[str] = []
        cost: float | None = None
        for number, batch in enumerate(batches, start=1):
            batch_reviews, batch_cost = self._review_batch(batch, number, notes)
            reviews.update(batch_reviews)
            cost = _add_cost(cost, batch_cost)
            if on_progress is not None:
                on_progress(number, len(batches))
        if len(findings) > len(selected):
            notes.append(
                f"{len(findings) - len(selected)} lower-severity findings were not sent for review "
                f"(limit {self._max_findings})."
            )
        merged = tuple(
            f.model_copy(update={"review": reviews[f.id]}) if f.id in reviews else f for f in findings
        )
        error = (
            f"all {len(batches)} review batches failed, see the notes" if batches and not reviews else None
        )
        return ReviewOutcome(merged, self._provider.name, len(reviews), cost, tuple(notes), error)

    def _review_batch(
        self, batch: Sequence[Finding], number: int, notes: list[str]
    ) -> tuple[dict[str, Review], float | None]:
        request = StructuredRequest(
            system=REVIEWER_SYSTEM_PROMPT,
            prompt=build_review_prompt(batch, secrets.token_hex(NONCE_BYTES)),
            json_schema=REVIEW_SCHEMA,
        )
        try:
            response = self._provider.complete_json(request)
        except LLMUnavailableError:
            raise
        except LLMError as exc:
            notes.append(f"Review batch {number} failed: {exc}")
            return {}, None
        return self._accept(response.data, {f.id for f in batch}, number, notes), response.cost_usd

    def _accept(
        self, data: JsonObject, expected_ids: set[str], number: int, notes: list[str]
    ) -> dict[str, Review]:
        try:
            parsed = ReviewBatch.model_validate(data)
        except ValidationError as exc:
            notes.append(f"Review batch {number} returned an invalid answer ({exc.error_count()} errors).")
            return {}
        accepted: dict[str, Review] = {}
        for item in parsed.reviews:
            if item.finding_id not in expected_ids:
                echoed = item.finding_id[:MAX_ECHOED_ID_CHARS]
                notes.append(f"Review batch {number} answered for unknown finding id {echoed!r}; ignored.")
                continue
            accepted[item.finding_id] = Review(
                verdict=item.verdict,
                confidence=item.confidence,
                rationale=item.rationale,
                counterevidence=item.counterevidence,
                fix=item.fix,
                reviewer=self._provider.name,
            )
        return accepted


def _add_cost(total: float | None, extra: float | None) -> float | None:
    if extra is None:
        return total
    return extra if total is None else total + extra
