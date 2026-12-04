from collections.abc import Callable

import httpx

from bearscan.core.models import Finding
from bearscan.retest.models import RetestRecord, RetestVerdict

Send = Callable[[], httpx.Response]

UNAUTHENTICATED = 401
RATE_LIMITED = 429


def retest_finding(finding: Finding, proof: str, replay: Send, control: Send) -> RetestRecord:
    """Replay the request that proved a finding; `control` is a normal request that must keep working."""
    if not proof:
        raise ValueError("A retest needs the text that proved the finding.")
    try:
        verdict, detail = _judge(proof, control(), replay)
    except httpx.HTTPError as exc:
        verdict, detail = RetestVerdict.INCONCLUSIVE, f"A request failed: {type(exc).__name__}."
    return RetestRecord(finding_id=finding.id, rule_id=finding.rule_id, verdict=verdict, detail=detail)


def _judge(proof: str, control: httpx.Response, replay: Send) -> tuple[RetestVerdict, str]:
    if not control.is_success:
        return RetestVerdict.INCONCLUSIVE, f"The control request failed ({control.status_code})."
    response = replay()
    if proof in response.text:
        return RetestVerdict.REPRODUCED, f"The proof is still in the response ({response.status_code})."
    # Why: none of these answers reached the code under test, so a missing proof says nothing about the fix.
    blocked = response.status_code in (UNAUTHENTICATED, RATE_LIMITED) or response.is_redirect
    if blocked or response.is_server_error:
        return RetestVerdict.INCONCLUSIVE, f"The replay was not answered normally ({response.status_code})."
    return RetestVerdict.FIXED, f"The proof is gone and normal use still works ({response.status_code})."
