import gzip
import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

import httpx
import pytest

from bearscan.installer.download import InstallError
from bearscan.installer.release import install_release_binary

BINARY = b"#!/bin/sh\necho fake\n"


def tarball(name: str) -> bytes:
    buffer = io.BytesIO()
    with tarfile.TarFile(fileobj=buffer, mode="w") as bundle:
        info = tarfile.TarInfo(name)
        info.size = len(BINARY)
        bundle.addfile(info, io.BytesIO(BINARY))
    return gzip.compress(buffer.getvalue())


def zipped(name: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr(name, BINARY)
    return buffer.getvalue()


def github(repo: str, tag: str, assets: dict[str, bytes], checksum: str | None = None) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == f"https://github.com/{repo}/releases/latest":
            return httpx.Response(302, headers={"location": f"https://github.com/{repo}/releases/tag/{tag}"})
        name = url.rsplit("/", 1)[-1]
        if name.endswith("checksums.txt"):
            lines = [
                f"{checksum or hashlib.sha256(data).hexdigest()}  {asset}" for asset, data in assets.items()
            ]
            return httpx.Response(200, content="\n".join(lines).encode())
        return httpx.Response(200, content=assets[name]) if name in assets else httpx.Response(404)

    return httpx.MockTransport(handle)


def test_should_install_trivy_from_its_verified_linux_tarball(tmp_path: Path) -> None:
    assets = {"trivy_0.76.2_Linux-64bit.tar.gz": tarball("trivy")}
    transport = github("aquasecurity/trivy", "v0.76.2", assets)

    target = install_release_binary("trivy", tmp_path, "x86_64", transport)

    assert target.read_bytes() == BINARY
    assert target.stat().st_mode & 0o111


def test_should_install_nuclei_from_its_verified_arm64_zip(tmp_path: Path) -> None:
    assets = {"nuclei_3.11.1_linux_arm64.zip": zipped("nuclei")}
    transport = github("projectdiscovery/nuclei", "v3.11.1", assets)

    assert install_release_binary("nuclei", tmp_path, "aarch64", transport).read_bytes() == BINARY


def test_should_refuse_an_archive_that_does_not_match_its_checksum(tmp_path: Path) -> None:
    assets = {"trufflehog_3.100.1_linux_amd64.tar.gz": tarball("trufflehog")}
    transport = github("trufflesecurity/trufflehog", "v3.100.1", assets, checksum="0" * 64)

    with pytest.raises(InstallError, match="does not match"):
        install_release_binary("trufflehog", tmp_path, "x86_64", transport)

    assert not (tmp_path / "trufflehog").exists()


def test_should_only_extract_the_named_binary_from_the_archive(tmp_path: Path) -> None:
    assets = {"trivy_0.76.2_Linux-64bit.tar.gz": tarball("../../evil")}
    transport = github("aquasecurity/trivy", "v0.76.2", assets)

    with pytest.raises(InstallError, match="does not contain trivy"):
        install_release_binary("trivy", tmp_path / "bin", "x86_64", transport)

    assert not (tmp_path / "evil").exists()
