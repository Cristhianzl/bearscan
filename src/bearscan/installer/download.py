import os
import tempfile
from pathlib import Path

import httpx

ARCHITECTURES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
EXECUTABLE_MODE = 0o755
DOWNLOAD_TIMEOUT_S = 120.0


class InstallError(Exception):
    pass


def expected_sha256(checksums: str, asset: str) -> str:
    for line in checksums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == asset:
            return parts[0].lower()
    raise InstallError(f"The published checksums file does not list {asset}.")


def fetch(client: httpx.Client, url: str) -> bytes:
    try:
        response = client.get(url)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise InstallError(f"Could not download {url.rsplit('/', 1)[-1]}: {exc}") from exc
    return response.content


def write_executable(target_dir: Path, name: str, content: bytes) -> Path:
    target_dir.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=target_dir, prefix=f".{name}-")
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
    Path(temporary).chmod(EXECUTABLE_MODE)
    target = target_dir / name
    Path(temporary).replace(target)
    return target
