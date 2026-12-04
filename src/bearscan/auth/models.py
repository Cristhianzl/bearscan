import base64
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

SESSION_TTL = timedelta(hours=24)


@dataclass(frozen=True)
class Identity:
    label: str
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    captured_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def is_expired(self, now: datetime) -> bool:
        return now - self.captured_at > SESSION_TTL


def bearer_identity(label: str, token: str) -> Identity:
    return Identity(label, (("Authorization", f"Bearer {token}"),))


def basic_identity(label: str, username: str, password: str) -> Identity:
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return Identity(label, (("Authorization", f"Basic {encoded}"),))
