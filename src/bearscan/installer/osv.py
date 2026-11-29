import hashlib
import os
import tempfile
from pathlib import Path

import httpx

RELEASE_BASE = "https://github.com/google/osv-scanner/releases/latest/download/"
CHECKSUMS_ASSET = "osv-scanner_SHA256SUMS"
ARCHITECTURES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
EXECUTABLE_MODE = 0o755
DOWNLOAD_TIMEOUT_S = 120.0


class InstallError(Exception):
    pass


def install_osv_scanner(target_dir: Path, machine: str, transport: httpx.BaseTransport | None = None) -> Path:
    arch = ARCHITECTURES.get(machine.lower())
    if arch is None:
        raise InstallError(f"osv-scanner has no Linux build for the {machine} architecture.")
    asset = f"osv-scanner_linux_{arch}"
    with httpx.Client(follow_redirects=True, timeout=DOWNLOAD_TIMEOUT_S, transport=transport) as client:
        expected = expected_sha256(_fetch(client, CHECKSUMS_ASSET).decode("utf-8", errors="replace"), asset)
        binary = _fetch(client, asset)
    if hashlib.sha256(binary).hexdigest() != expected:
        raise InstallError(f"{asset} does not match its published SHA-256; nothing was installed.")
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "osv-scanner"
    descriptor, temporary = tempfile.mkstemp(dir=target_dir, prefix=".osv-scanner-")
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(binary)
    Path(temporary).chmod(EXECUTABLE_MODE)
    Path(temporary).replace(target)
    return target


def expected_sha256(checksums: str, asset: str) -> str:
    for line in checksums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == asset:
            return parts[0].lower()
    raise InstallError(f"{CHECKSUMS_ASSET} does not list {asset}.")


def _fetch(client: httpx.Client, asset: str) -> bytes:
    try:
        response = client.get(RELEASE_BASE + asset)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        raise InstallError(f"Could not download {asset}: {exc}") from exc
    return response.content
