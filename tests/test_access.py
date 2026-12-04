from collections.abc import Callable

import httpx
import pytest

from bearscan.access.executor import run_access_checks
from bearscan.access.models import AccessControlCategory, AccessControlCheck, AccessControlResult, Account
from bearscan.auth.models import bearer_identity

TARGET = "https://staging.example.com/"
ALICE = Account(bearer_identity("alice", "token-a"), ("/api/orders/1",))
BOB = Account(bearer_identity("bob", "token-b"), ("/api/orders/2",))
OWNERS = {"/api/orders/1": "Bearer token-a", "/api/orders/2": "Bearer token-b"}

Handler = Callable[[httpx.Request], httpx.Response]


def order(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"path": request.url.path, "email": "alice@example.com"})


def enforced(request: httpx.Request) -> httpx.Response:
    allowed = request.headers.get("authorization") == OWNERS[request.url.path]
    return order(request) if allowed else httpx.Response(403, text="denied")


def any_login_is_enough(request: httpx.Request) -> httpx.Response:
    return order(request) if "authorization" in request.headers else httpx.Response(401)


def check_all(handler: Handler, *accounts: Account) -> tuple[AccessControlCheck, ...]:
    return run_access_checks(TARGET, accounts or (ALICE, BOB), transport=httpx.MockTransport(handler))


def results(checks: tuple[AccessControlCheck, ...]) -> set[AccessControlResult]:
    return {check.result for check in checks}


def test_should_report_vulnerable_when_another_account_reads_the_object() -> None:
    checks = check_all(any_login_is_enough)

    assert [(check.owner, check.other) for check in checks] == [("alice", "bob"), ("bob", "alice")]
    assert results(checks) == {AccessControlResult.VULNERABLE}


def test_should_report_secure_when_only_the_owner_can_read_the_object() -> None:
    assert results(check_all(enforced)) == {AccessControlResult.SECURE}


def test_should_only_send_read_requests() -> None:
    methods: set[str] = set()

    def record(request: httpx.Request) -> httpx.Response:
        methods.add(request.method)
        return any_login_is_enough(request)

    check_all(record)

    assert methods == {"GET"}


def test_should_not_report_a_page_anyone_can_open() -> None:
    assert results(check_all(order)) == {AccessControlResult.INCONCLUSIVE}


def test_should_report_secure_when_others_are_sent_to_the_login_page() -> None:
    def to_login(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, text="log in")
        response = enforced(request)
        return response if response.is_success else httpx.Response(302, headers={"Location": "/login"})

    assert results(check_all(to_login)) == {AccessControlResult.SECURE}


def test_should_not_call_access_secure_when_the_other_session_expired() -> None:
    def bob_expired(request: httpx.Request) -> httpx.Response:
        expired = request.headers.get("authorization") == "Bearer token-b"
        return httpx.Response(401) if expired else any_login_is_enough(request)

    assert results(check_all(bob_expired)) == {AccessControlResult.INCONCLUSIVE}


def test_should_be_inconclusive_when_the_other_account_gets_its_own_content() -> None:
    def profile(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"profile of {request.headers.get('authorization')}")

    assert results(check_all(profile)) == {AccessControlResult.INCONCLUSIVE}


def test_should_be_inconclusive_when_the_server_is_down() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    assert results(check_all(down)) == {AccessControlResult.INCONCLUSIVE}


def test_should_check_privileged_functions_as_bfla() -> None:
    admin = Account(ALICE.identity, ALICE.owned_paths, privileged_paths=("/admin/users",))

    checks = check_all(any_login_is_enough, admin, BOB)

    privileged = [check for check in checks if check.category is AccessControlCategory.BFLA]
    assert [(check.url, check.result) for check in privileged] == [
        ("https://staging.example.com/admin/users", AccessControlResult.VULNERABLE)
    ]


def test_should_attach_both_requests_without_credentials_when_building_a_finding() -> None:
    finding = check_all(any_login_is_enough)[0].to_finding()

    proof = "\n".join(finding.evidence.context)
    assert "as alice -> 200" in proof
    assert "as bob -> 200" in proof
    assert not any(secret in finding.model_dump_json() for secret in ("token-a", "token-b", "alice@example"))


def test_should_reject_a_single_account_or_one_without_an_object() -> None:
    with pytest.raises(ValueError, match="two accounts"):
        check_all(enforced, ALICE)
    with pytest.raises(ValueError, match="needs a path it owns"):
        Account(ALICE.identity, ())
