import gzip
import hashlib
import io
import tarfile
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

import httpx

from bearscan.installer.download import (
    ARCHITECTURES,
    DOWNLOAD_TIMEOUT_S,
    InstallError,
    expected_sha256,
    fetch,
    write_executable,
)
from bearscan.installer.osv import install_osv_scanner


@dataclass(frozen=True)
class GithubRelease:
    repo: str
    asset: str
    checksums: str
    arches: Mapping[str, str]


# Why: Debian and Ubuntu lack these or ship versions too old (gitleaks before 8.19 has no `git` command);
# each project publishes a checksums file for its builds.
RELEASES = {
    "gitleaks": GithubRelease(
        "gitleaks/gitleaks",
        "gitleaks_{version}_linux_{arch}.tar.gz",
        "gitleaks_{version}_checksums.txt",
        {"amd64": "x64", "arm64": "arm64"},
    ),
    "trufflehog": GithubRelease(
        "trufflesecurity/trufflehog",
        "trufflehog_{version}_linux_{arch}.tar.gz",
        "trufflehog_{version}_checksums.txt",
        {"amd64": "amd64", "arm64": "arm64"},
    ),
    "trivy": GithubRelease(
        "aquasecurity/trivy",
        "trivy_{version}_Linux-{arch}.tar.gz",
        "trivy_{version}_checksums.txt",
        {"amd64": "64bit", "arm64": "ARM64"},
    ),
    "nuclei": GithubRelease(
        "projectdiscovery/nuclei",
        "nuclei_{version}_linux_{arch}.zip",
        "nuclei_{version}_checksums.txt",
        {"amd64": "amd64", "arm64": "arm64"},
    ),
}


def install_release_binary(
    tool: str, target_dir: Path, machine: str, transport: httpx.BaseTransport | None = None
) -> Path:
    if tool == "osv-scanner":
        return install_osv_scanner(target_dir, machine, transport)
    release = RELEASES[tool]
    arch = ARCHITECTURES.get(machine.lower())
    if arch is None:
        raise InstallError(f"{tool} has no Linux build for the {machine} architecture.")
    with httpx.Client(follow_redirects=True, timeout=DOWNLOAD_TIMEOUT_S, transport=transport) as client:
        tag = _latest_tag(client, release.repo)
        version = tag.removeprefix("v")
        asset = release.asset.format(version=version, arch=release.arches[arch])
        checksums = release.checksums.format(version=version)
        base = f"https://github.com/{release.repo}/releases/download/{tag}/"
        expected = expected_sha256(fetch(client, base + checksums).decode(errors="replace"), asset)
        archive = fetch(client, base + asset)
    if hashlib.sha256(archive).hexdigest() != expected:
        raise InstallError(f"{asset} does not match its published SHA-256; nothing was installed.")
    return write_executable(target_dir, tool, _extract(archive, asset, tool))


def _latest_tag(client: httpx.Client, repo: str) -> str:
    # Why: the redirect of /releases/latest names the tag without using the rate-limited GitHub API.
    try:
        response = client.get(f"https://github.com/{repo}/releases/latest", follow_redirects=False)
    except httpx.HTTPError as exc:
        raise InstallError(f"Could not find the latest {repo} release: {exc}") from exc
    location = str(response.headers.get("location", ""))
    if "/releases/tag/" not in location:
        raise InstallError(f"Could not find the latest {repo} release.")
    return location.rsplit("/", 1)[-1]


def _extract(archive: bytes, asset: str, binary: str) -> bytes:
    # Why: only the one executable is read, by name, so archive paths can never write outside target_dir.
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for name in bundle.namelist():
                if PurePosixPath(name).name == binary:
                    return bundle.read(name)
    else:
        with gzip.GzipFile(fileobj=io.BytesIO(archive)) as raw, tarfile.TarFile(fileobj=raw) as bundle:
            for member in bundle.getmembers():
                handle = bundle.extractfile(member) if member.isfile() else None
                if handle is not None and PurePosixPath(member.name).name == binary:
                    return handle.read()
    raise InstallError(f"{asset} does not contain {binary}.")
