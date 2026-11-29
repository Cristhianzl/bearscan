from dataclasses import dataclass, field
from urllib.parse import urldefrag, urlsplit

import httpx

MAX_BODY_CHARS = 200_000
REQUEST_TIMEOUT_S = 15.0
USER_AGENT = "bearscan (defensive audit; https://github.com/cristhianzl/bearscan)"


@dataclass(frozen=True)
class Snapshot:
    url: str
    status: int
    headers: dict[str, str]
    set_cookies: tuple[str, ...] = ()
    body: str = ""
    kind: str = "document"

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";", 1)[0].strip().lower()

    @property
    def is_json(self) -> bool:
        return self.content_type.endswith("json")


@dataclass(frozen=True)
class CrawlResult:
    pages: tuple[Snapshot, ...]
    apis: tuple[Snapshot, ...]
    mode: str
    notes: tuple[str, ...] = field(default=())


def same_origin(url: str, base: str) -> bool:
    left, right = urlsplit(url), urlsplit(base)
    return (left.scheme, left.netloc) == (right.scheme, right.netloc)


def normalize(url: str) -> str:
    return urldefrag(url)[0]


def from_httpx(response: httpx.Response, kind: str = "document") -> Snapshot:
    headers = {key.lower(): value for key, value in response.headers.items()}
    return Snapshot(
        url=str(response.url),
        status=response.status_code,
        headers=headers,
        set_cookies=tuple(response.headers.get_list("set-cookie")),
        body=response.text[:MAX_BODY_CHARS],
        kind=kind,
    )


def http_client(verify: bool, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(
        verify=verify,
        follow_redirects=True,
        timeout=REQUEST_TIMEOUT_S,
        headers={"User-Agent": USER_AGENT},
        transport=transport,
    )
