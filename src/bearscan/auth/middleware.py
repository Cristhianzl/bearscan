import httpx

from bearscan.auth.models import Identity
from bearscan.web.snapshot import http_client, same_origin


class OffTargetRequestError(Exception):
    pass


def identity_client(
    identity: Identity, target: str, verify: bool = True, transport: httpx.BaseTransport | None = None
) -> httpx.Client:
    def refuse_other_origins(request: httpx.Request) -> None:
        if not same_origin(str(request.url), target):
            raise OffTargetRequestError(f"{request.url.host} is outside the target {target}")

    client = http_client(verify, transport)
    # Why: a redirect to the login page would otherwise read as a successful 200.
    client.follow_redirects = False
    client.headers.update(identity.headers)
    client.event_hooks = {"request": [refuse_other_origins]}
    return client
