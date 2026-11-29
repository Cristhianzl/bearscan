import hashlib
import stat
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from bearscan.cli.app import app
from bearscan.installer.osv import InstallError, expected_sha256, install_osv_scanner
from bearscan.installer.plan import SystemInfo, build_plan


def system(platform: str, present: set[str], apt: set[str] | None = None, root: bool = False) -> SystemInfo:
    return SystemInfo(
        platform=platform,
        which=lambda name: f"/usr/bin/{name}" if name in present else None,
        is_root=root,
        apt_has=lambda package: package in (apt or set()),
    )


def test_should_plan_one_brew_install_for_missing_tools_when_on_macos() -> None:
    plan = build_plan(system("darwin", {"brew", "gitleaks", "semgrep"}))

    [step] = plan.steps
    assert step.argv == (
        "brew",
        "install",
        "trufflehog",
        "osv-scanner",
        "trivy",
        "testssl",
        "sslscan",
        "whatweb",
        "nuclei",
    )
    assert plan.installed == ("gitleaks", "semgrep")


def test_should_use_apt_pipx_and_release_binary_when_on_kali() -> None:
    packaged = {"gitleaks", "trufflehog", "trivy", "testssl.sh", "sslscan", "whatweb", "nuclei"}

    plan = build_plan(system("linux", {"apt-get", "pipx"}, apt=packaged))

    commands = [step.argv for step in plan.steps]
    assert commands[0] == ("sudo", "apt-get", "update")
    assert commands[1] == (
        "sudo",
        "apt-get",
        "install",
        "-y",
        "gitleaks",
        "trufflehog",
        "trivy",
        "testssl.sh",
        "sslscan",
        "whatweb",
        "nuclei",
    )
    assert commands[2] == ("pipx", "install", "semgrep")
    assert plan.steps[3].download
    assert plan.manual == ()


def test_should_skip_sudo_and_list_unpackaged_tools_when_root_on_plain_debian() -> None:
    plan = build_plan(system("linux", {"apt-get", "uv"}, apt={"gitleaks", "sslscan"}, root=True))

    assert plan.steps[1].argv == ("apt-get", "install", "-y", "gitleaks", "sslscan")
    assert ("uv", "tool", "install", "semgrep") in [step.argv for step in plan.steps]
    assert set(plan.manual) == {"trufflehog", "trivy", "testssl.sh", "whatweb", "nuclei"}


def test_should_plan_nothing_when_every_tool_is_installed() -> None:
    present = {"brew", "gitleaks", "trufflehog", "semgrep", "osv-scanner", "trivy", "testssl", "sslscan"}
    present |= {"whatweb", "nuclei"}

    plan = build_plan(system("darwin", present))

    assert (plan.steps, plan.manual, len(plan.installed)) == ((), (), 9)


def test_should_mark_everything_manual_when_no_package_manager_is_known() -> None:
    plan = build_plan(system("linux", set()))

    assert plan.steps == ()
    assert len(plan.manual) == 9


def osv_transport(binary: bytes, published: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("osv-scanner_SHA256SUMS"):
            return httpx.Response(
                200, text=f"{published}  osv-scanner_linux_amd64\nabc  osv-scanner_linux_arm64\n"
            )
        return httpx.Response(200, content=binary)

    return httpx.MockTransport(handler)


def test_should_install_executable_binary_when_checksum_matches(tmp_path: Path) -> None:
    binary = b"\x7fELF fake osv-scanner"
    transport = osv_transport(binary, hashlib.sha256(binary).hexdigest())

    target = install_osv_scanner(tmp_path / "bin", "x86_64", transport=transport)

    assert target.read_bytes() == binary
    assert target.stat().st_mode & stat.S_IXUSR


def test_should_refuse_binary_when_checksum_does_not_match(tmp_path: Path) -> None:
    transport = osv_transport(b"tampered", "0" * 64)

    with pytest.raises(InstallError, match="SHA-256"):
        install_osv_scanner(tmp_path / "bin", "x86_64", transport=transport)

    assert not (tmp_path / "bin" / "osv-scanner").exists()


def test_should_raise_when_checksum_file_does_not_list_the_asset() -> None:
    with pytest.raises(InstallError, match="does not list"):
        expected_sha256("abc  osv-scanner_darwin_arm64\n", "osv-scanner_linux_amd64")


def test_should_show_plan_without_installing_when_dry_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("bearscan.cli.setup_command.current_system", lambda: system("darwin", {"brew"}))
    calls: list[list[str]] = []
    monkeypatch.setattr("bearscan.cli.setup_command.run_interactive", lambda argv: calls.append(argv) or 0)

    result = CliRunner().invoke(app, ["setup", "--dry-run"], env={"COLUMNS": "200", "NO_COLOR": "1"})

    assert result.exit_code == 0, result.output
    assert (
        "brew install gitleaks trufflehog semgrep osv-scanner trivy testssl sslscan whatweb nuclei"
        in result.stdout
    )
    assert calls == []
