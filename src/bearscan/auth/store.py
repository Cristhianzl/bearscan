from datetime import UTC, datetime
from pathlib import Path

from platformdirs import user_data_dir
from pydantic import TypeAdapter

from bearscan.auth.models import Identity
from bearscan.core.store import APP_NAME, PRIVATE_DIR_MODE, PRIVATE_FILE_MODE

IDENTITIES_FILE = "identities.json"
IDENTITIES = TypeAdapter(tuple[Identity, ...])


class IdentityStoreError(Exception):
    pass


class IdentityStore:
    def __init__(self, path: Path | None = None) -> None:
        self._path = path or Path(user_data_dir(APP_NAME, appauthor=False)) / IDENTITIES_FILE

    def load(self) -> tuple[Identity, ...]:
        if not self._path.exists():
            return ()
        try:
            identities = IDENTITIES.validate_json(self._path.read_text(encoding="utf-8"))
        except ValueError:
            # Why: pydantic quotes the invalid input in its message, and here that input is a live session.
            raise IdentityStoreError(f"{self._path} is damaged; delete it and log in again.") from None
        now = datetime.now(UTC)
        return tuple(identity for identity in identities if not identity.is_expired(now))

    def add(self, identity: Identity) -> None:
        self._save((*self._without(identity.label), identity))

    def remove(self, label: str) -> None:
        self._save(self._without(label))

    def _without(self, label: str) -> tuple[Identity, ...]:
        return tuple(identity for identity in self.load() if identity.label != label)

    def _save(self, identities: tuple[Identity, ...]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
        self._path.touch(mode=PRIVATE_FILE_MODE, exist_ok=True)
        self._path.write_bytes(IDENTITIES.dump_json(identities, indent=2))
