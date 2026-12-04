from collections.abc import Sequence
from enum import StrEnum

import httpx

from bearscan.core.models import Evidence, FrozenModel
from bearscan.core.redaction import clip_text
from bearscan.evidence.inspect import redact_headers, redact_text
from bearscan.web.snapshot import MAX_BODY_CHARS

MAX_EXCERPT_CHARS = 1000


class ProofLevel(StrEnum):
    STATIC = "static"
    OBSERVED = "observed"
    CONFIRMED = "confirmed"


class HttpExchange(FrozenModel):
    identity: str
    method: str
    url: str
    status: int
    request_headers: tuple[tuple[str, str], ...]
    response_headers: tuple[tuple[str, str], ...]
    body_excerpt: str

    @property
    def summary(self) -> str:
        return f"{self.method} {self.url} as {self.identity} -> {self.status}"

    @property
    def lines(self) -> tuple[str, ...]:
        request = (f"> {name}: {value}" for name, value in self.request_headers)
        response = (f"< {name}: {value}" for name, value in self.response_headers)
        return (self.summary, *request, *response, *self.body_excerpt.splitlines())


def record_exchange(response: httpx.Response, identity: str) -> HttpExchange:
    request = response.request
    # Why: redact before clipping, because a secret cut in half no longer matches its pattern.
    body = redact_text(response.text[:MAX_BODY_CHARS])
    return HttpExchange(
        identity=identity,
        method=request.method,
        url=redact_text(str(request.url)),
        status=response.status_code,
        request_headers=redact_headers(request.headers.multi_items()),
        response_headers=redact_headers(response.headers.multi_items()),
        body_excerpt=clip_text(body, MAX_EXCERPT_CHARS),
    )


def build_http_evidence(proof: ProofLevel, exchanges: Sequence[HttpExchange]) -> Evidence:
    return Evidence(
        snippet="; ".join(exchange.summary for exchange in exchanges),
        context_start=1,
        context=(f"proof: {proof}", *(line for exchange in exchanges for line in exchange.lines)),
    )
