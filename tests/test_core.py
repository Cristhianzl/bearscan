from support import make_jwt

from bearscan.checks.jwt import jwt_role
from bearscan.checks.rules import load_rules
from bearscan.core.redaction import mask_secret, mask_spans
from bearscan.llm.json_extract import extract_json_object


def test_should_keep_prefix_when_masking_a_long_secret() -> None:
    assert mask_secret("AKIA" + "X" * 16) == "AKIA...[redacted:20]"


def test_should_hide_everything_when_masking_a_short_secret() -> None:
    assert mask_secret("abc12345") == "...[redacted:8]"


def test_should_merge_overlapping_spans_when_masking() -> None:
    assert mask_spans("token=abcdefghijklmnop end", [(6, 14), (10, 22)]) == "token=abcd...[redacted:16] end"


def test_should_read_role_when_jwt_payload_is_valid() -> None:
    assert jwt_role(make_jwt("service_role")) == "service_role"


def test_should_return_none_when_jwt_payload_is_garbage() -> None:
    assert jwt_role("eyJhbGciOi.eyJ!!!notbase64.sig") is None


def test_should_load_catalog_with_unique_ids_and_fallback_last() -> None:
    rules = load_rules()
    secret_rules = [rule for rule in rules if rule.spec.secret]

    assert len({rule.spec.id for rule in rules}) == len(rules) >= 30
    assert secret_rules[-1].spec.fallback


def test_should_extract_json_object_when_wrapped_in_a_code_fence() -> None:
    assert extract_json_object('Sure:\n```json\n{"reviews": []}\n```') == {"reviews": []}


def test_should_skip_invalid_braces_when_extracting_json() -> None:
    assert extract_json_object('{oops} then {"ok": true}') == {"ok": True}


def test_should_return_none_when_text_has_no_json_object() -> None:
    assert extract_json_object("no json here") is None
