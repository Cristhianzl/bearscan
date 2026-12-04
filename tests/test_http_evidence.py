import httpx
import pytest
from support import AWS_KEY, make_jwt

from bearscan.evidence.http import MAX_EXCERPT_CHARS, ProofLevel, build_http_evidence, record_exchange
from bearscan.evidence.inspect import redact_headers, redact_text

TOKEN = "s3ss10n-value"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('{"access_token": "abc.def", "id": 7}', "abc.def"),
        ('{"password":"two words \\" quoted"}', "quoted"),
        ('{"refreshToken": 12345678}', "12345678"),
        ("grant_type=password&password=hunter2&user=ana", "hunter2"),
        ("https://app.example.com/cb?access_token=xyz987", "xyz987"),
        (f'{{"key": "{AWS_KEY}"}}', AWS_KEY),
        (f"jwt {make_jwt('admin')}", make_jwt("admin")),
        ("contact joao.silva@example.com", "joao"),
        ("cpf 123.456.789-09", "123.456"),
        ("card 4111 1111 1111 1111", "4111"),
        ("phone (11) 98765-4321", "98765"),
    ],
)
def test_should_remove_secrets_and_personal_data(text: str, secret: str) -> None:
    assert secret not in redact_text(text)


def test_should_keep_ordinary_content_readable() -> None:
    text = '{"id": 1733250000, "status": "paid", "created": "2026-12-03T18:00:00Z"}'

    assert redact_text(text) == text


def test_should_hide_credentials_but_keep_cookie_attributes() -> None:
    headers = [("Authorization", TOKEN), ("Cookie", TOKEN), ("Set-Cookie", f"sid={TOKEN}; HttpOnly; Path=/")]

    redacted = dict(redact_headers(headers))

    assert redacted["Set-Cookie"] == "sid=[redacted]; HttpOnly; Path=/"
    assert TOKEN not in str(redacted)


def test_should_redact_a_secret_that_the_excerpt_would_cut_in_half() -> None:
    padding = "x" * (MAX_EXCERPT_CHARS - 25)
    request = httpx.Request("GET", "https://app.example.com/")
    response = httpx.Response(200, text=f'{padding} "password": "{TOKEN * 3}"', request=request)

    exchange = record_exchange(response, "alice")

    assert TOKEN[:4] not in exchange.body_excerpt


def test_should_state_proof_level_and_exchange_when_building_evidence() -> None:
    request = httpx.Request("GET", "https://app.example.com/orders/1")
    exchange = record_exchange(httpx.Response(200, text="order", request=request), "bob")

    evidence = build_http_evidence(ProofLevel.CONFIRMED, [exchange])

    assert evidence.snippet == "GET https://app.example.com/orders/1 as bob -> 200"
    assert evidence.context[0] == "proof: confirmed"
    assert evidence.context[-1] == "order"
