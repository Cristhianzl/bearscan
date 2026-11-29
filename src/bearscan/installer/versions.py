import importlib
from importlib import metadata

import httpx

from bearscan import __version__

PYPI_URL = "https://pypi.org/pypi/bearscan/json"
PYPI_TIMEOUT_S = 15.0


class VersionCheckError(Exception):
    pass


def latest_version(transport: httpx.BaseTransport | None = None) -> str:
    try:
        with httpx.Client(timeout=PYPI_TIMEOUT_S, transport=transport) as client:
            response = client.get(PYPI_URL)
            response.raise_for_status()
            version = response.json()["info"]["version"]
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
        raise VersionCheckError(f"Could not read the latest version from PyPI: {exc}") from exc
    if not isinstance(version, str):
        raise VersionCheckError("PyPI returned an unexpected version.")
    return version


def is_newer(candidate: str, current: str = __version__) -> bool:
    def parts(version: str) -> tuple[int, ...]:
        return tuple(int(piece) if piece.isdigit() else 0 for piece in version.split("+")[0].split("."))

    return parts(candidate) > parts(current)


def installed_version() -> str:
    # Why: reads the version from disk again, so an upgrade done by another process during this run is seen.
    importlib.invalidate_caches()
    try:
        return metadata.version("bearscan")
    except metadata.PackageNotFoundError:
        return __version__
