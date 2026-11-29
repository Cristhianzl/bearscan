import hashlib

FINGERPRINT_LENGTH = 16
FIELD_SEPARATOR = "\x1f"
SECRET_SCOPE = "secret"  # noqa: S105


def compute_fingerprint(rule_id: str, path: str, line_text: str, match: str) -> str:
    # Why: hashing the normalized line, not its number, keeps the id stable when code above it moves.
    normalized = " ".join(line_text.split())
    payload = FIELD_SEPARATOR.join((rule_id, path, normalized, match))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:FINGERPRINT_LENGTH]


def secret_fingerprint(path: str, secret: str) -> str:
    # Why: keying on the value, not the rule, merges bearscan, gitleaks, and trufflehog hits for one secret.
    return compute_fingerprint(SECRET_SCOPE, path, "", secret)
