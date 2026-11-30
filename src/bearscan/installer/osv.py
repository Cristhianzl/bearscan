import hashlib
from pathlib import Path

import httpx

from bearscan.installer.download import (
    ARCHITECTURES,
    DOWNLOAD_TIMEOUT_S,
    InstallError,
    expected_sha256,
    fetch,
    write_executable,
)

RELEASE_BASE = "https://github.com/google/osv-scanner/releases/latest/download/"
CHECKSUMS_ASSET = "osv-scanner_SHA256SUMS"


def install_osv_scanner(target_dir: Path, machine: str, transport: httpx.BaseTransport | None = None) -> Path:
    arch = ARCHITECTURES.get(machine.lower())
    if arch is None:
        raise InstallError(f"osv-scanner has no Linux build for the {machine} architecture.")
    asset = f"osv-scanner_linux_{arch}"
    with httpx.Client(follow_redirects=True, timeout=DOWNLOAD_TIMEOUT_S, transport=transport) as client:
        expected = expected_sha256(
            fetch(client, RELEASE_BASE + CHECKSUMS_ASSET).decode(errors="replace"), asset
        )
        binary = fetch(client, RELEASE_BASE + asset)
    if hashlib.sha256(binary).hexdigest() != expected:
        raise InstallError(f"{asset} does not match its published SHA-256; nothing was installed.")
    return write_executable(target_dir, "osv-scanner", binary)
