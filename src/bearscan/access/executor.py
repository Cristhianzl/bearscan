from collections.abc import Sequence
from urllib.parse import urljoin

import httpx

from bearscan.access.models import AccessControlCategory, AccessControlCheck, AccessControlResult, Account
from bearscan.auth.middleware import identity_client
from bearscan.auth.models import Identity
from bearscan.evidence.http import record_exchange

ANONYMOUS = Identity("anonymous")
DENIED = frozenset({401, 403, 404})
MIN_ACCOUNTS = 2


def run_access_checks(
    target: str,
    accounts: Sequence[Account],
    verify: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> tuple[AccessControlCheck, ...]:
    if len(accounts) < MIN_ACCOUNTS:
        raise ValueError("Access checks need two accounts: one that owns the object and one that does not.")
    checker = _Checker(target, verify, transport)
    return tuple(
        checker.check(owner, other, category, path)
        for owner in accounts
        for other in accounts
        if other is not owner
        for category, path in owner.protected
    )


class _Checker:
    def __init__(self, target: str, verify: bool, transport: httpx.BaseTransport | None) -> None:
        self._target = target
        self._verify = verify
        self._transport = transport

    def check(
        self, owner: Account, other: Account, category: AccessControlCategory, path: str
    ) -> AccessControlCheck:
        base = AccessControlCheck(
            owner=owner.identity.label,
            other=other.identity.label,
            url=urljoin(self._target, path),
            category=category,
            result=AccessControlResult.INCONCLUSIVE,
            detail="",
        )
        try:
            return self._compare(base, owner, other, path)
        except httpx.HTTPError as exc:
            return base.model_copy(update={"detail": f"A request failed: {type(exc).__name__}."})

    def _compare(
        self, base: AccessControlCheck, owner: Account, other: Account, path: str
    ) -> AccessControlCheck:
        # Why: an expired session is refused everywhere, which would look like a working access control.
        expected = self._get(owner.identity, path)
        own_path = other.owned_paths[0]
        for label, tried, response in (
            (base.owner, path, expected),
            (base.other, own_path, self._get(other.identity, own_path)),
        ):
            if not (response.is_success and response.content):
                detail = f"{label} could not read {tried} ({response.status_code})."
                return base.model_copy(update={"detail": detail})
        if self._get(ANONYMOUS, path).content == expected.content:
            detail = f"{path} is served without a login: it is public, or it has no authentication."
            return base.model_copy(update={"detail": detail})
        crossed = self._get(other.identity, path)
        result, detail = _judge(expected, crossed, base)
        exchanges = (record_exchange(expected, base.owner), record_exchange(crossed, base.other))
        return base.model_copy(update={"result": result, "detail": detail, "exchanges": exchanges})

    def _get(self, identity: Identity, path: str) -> httpx.Response:
        with identity_client(identity, self._target, self._verify, self._transport) as client:
            return client.get(urljoin(self._target, path))


def _judge(
    expected: httpx.Response, crossed: httpx.Response, base: AccessControlCheck
) -> tuple[AccessControlResult, str]:
    if crossed.is_success and crossed.content == expected.content:
        detail = f"{base.other} received the same content as {base.owner} at GET {base.url}."
        return AccessControlResult.VULNERABLE, detail
    if crossed.status_code in DENIED or crossed.is_redirect:
        return AccessControlResult.SECURE, f"{base.other} was refused ({crossed.status_code})."
    detail = f"{base.other} received different content ({crossed.status_code}); review it by hand."
    return AccessControlResult.INCONCLUSIVE, detail
