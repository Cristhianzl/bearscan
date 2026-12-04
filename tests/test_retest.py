import httpx
import pytest

from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.core.severity import Severity
from bearscan.retest.executor import retest_finding
from bearscan.retest.models import RetestVerdict

PROOF = "alice's order"
FINDING = build_url_finding(
    "https://staging.example.com/orders/1",
    UrlIssue("access", "bola", "Bob reads Alice's order", Severity.HIGH, "detail", "fix"),
)


def answer(status: int, text: str = "") -> httpx.Response:
    return httpx.Response(status, text=text)


def unreachable() -> httpx.Response:
    raise httpx.ConnectError("refused")


@pytest.mark.parametrize(
    ("replay", "control", "verdict"),
    [
        (answer(200, PROOF), answer(200), RetestVerdict.REPRODUCED),
        (answer(403), answer(200), RetestVerdict.FIXED),
        (answer(200, "empty list"), answer(200), RetestVerdict.FIXED),
        (answer(403), answer(500), RetestVerdict.INCONCLUSIVE),
        (answer(401), answer(200), RetestVerdict.INCONCLUSIVE),
        (answer(429), answer(200), RetestVerdict.INCONCLUSIVE),
        (answer(503), answer(200), RetestVerdict.INCONCLUSIVE),
        (httpx.Response(302, headers={"Location": "/login"}), answer(200), RetestVerdict.INCONCLUSIVE),
    ],
)
def test_should_only_call_a_finding_fixed_when_the_app_answered_normally(
    replay: httpx.Response, control: httpx.Response, verdict: RetestVerdict
) -> None:
    record = retest_finding(FINDING, PROOF, lambda: replay, lambda: control)

    assert (record.finding_id, record.verdict) == (FINDING.id, verdict)


def test_should_be_inconclusive_when_the_server_is_down() -> None:
    record = retest_finding(FINDING, PROOF, unreachable, lambda: answer(200))

    assert record.verdict is RetestVerdict.INCONCLUSIVE


def test_should_reject_an_empty_proof() -> None:
    with pytest.raises(ValueError, match="text that proved"):
        retest_finding(FINDING, "", lambda: answer(200), lambda: answer(200))
