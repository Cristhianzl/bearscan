import base64
import binascii
import json

from bearscan.core.severity import Severity

SERVICE_ROLE = "service_role"
SERVICE_ROLE_TITLE = "Supabase service_role JWT (bypasses Row Level Security)"
# Why: the Supabase anon key is designed to ship to browsers; reporting it is noise, not a finding.
PUBLIC_ROLES = frozenset({"anon"})


def jwt_role(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    segment = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(segment))
    except (binascii.Error, ValueError):
        return None
    role = claims.get("role") if isinstance(claims, dict) else None
    return role if isinstance(role, str) else None


def classify_jwt(token: str, severity: Severity, title: str) -> tuple[Severity, str] | None:
    role = jwt_role(token)
    if role == SERVICE_ROLE:
        return Severity.CRITICAL, SERVICE_ROLE_TITLE
    if role in PUBLIC_ROLES:
        return None
    return severity, title
