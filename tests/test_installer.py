import hashlib
import stat
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from bearscan import __version__
from bearscan.cli.app import app
from bearscan.installer.download import InstallError, expected_sha256
from bearscan.installer.osv import install_osv_scanner
from bearscan.installer.plan import SystemInfo, build_plan
from bearscan.installer.self_install import detect_install_method
from bearscan.installer.versions import is_newer, latest_version


def system(platform: str, present: set[str], apt: set[str] | None = None, root: bool = False) -> SystemInfo:
    return SystemInfo(
        platform=platform,
        which=lambda name: f"/usr/bin/{name}" if name in present else None,
        is_root=root,
        apt_has=lambda package: package in (apt or set()),
    )


def test_should_plan_one_brew_install_for_missing_tools_when_on_macos() -> None:
    plan = build_plan(system("darwin", {"brew", "gitleaks", "semgrep"}))

    brew, whatweb = plan.steps
    assert brew.argv == (
        "brew",
        "install",
        "trufflehog",
        "osv-scanner",
        "trivy",
        "testssl",
        "sslscan",
        "nuclei",
        "ruby",
    )
    assert (whatweb.tools, whatweb.ruby_source) == (("whatweb",), True)
    assert plan.installed == ("gitleaks", "semgrep", "playwright")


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
        "trufflehog",
        "trivy",
        "testssl.sh",
        "sslscan",
        "whatweb",
        "nuclei",
    )
    assert ("pipx", "install", "semgrep") in commands
    assert {step.tools[0] for step in plan.steps if step.download} == {"gitleaks", "osv-scanner"}
    assert plan.manual == ()


def test_should_skip_sudo_and_list_unpackaged_tools_when_root_on_plain_debian() -> None:
    plan = build_plan(system("linux", {"apt-get", "uv"}, apt={"gitleaks", "sslscan"}, root=True))

    assert plan.steps[1].argv == ("apt-get", "install", "-y", "sslscan")
    assert ("uv", "tool", "install", "semgrep") in [step.argv for step in plan.steps]
    assert set(plan.manual) == {"testssl.sh", "whatweb"}
    downloads = {step.tools[0] for step in plan.steps if step.download}
    assert downloads == {"gitleaks", "trufflehog", "osv-scanner", "trivy", "nuclei"}


def test_should_plan_nothing_when_every_tool_is_installed() -> None:
    present = {"brew", "gitleaks", "trufflehog", "semgrep", "osv-scanner", "trivy", "testssl", "sslscan"}
    present |= {"whatweb", "nuclei"}

    plan = build_plan(system("darwin", present))

    assert (plan.steps, plan.manual, len(plan.installed)) == ((), (), 10)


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
        "brew install gitleaks trufflehog semgrep osv-scanner trivy testssl sslscan nuclei ruby"
        in result.stdout
    )
    assert "build WhatWeb from its pinned release with Homebrew Ruby" in result.stdout
    assert calls == []


def test_should_add_browser_package_and_download_when_playwright_is_missing_on_macos() -> None:
    present = {
        "brew",
        "gitleaks",
        "trufflehog",
        "semgrep",
        "osv-scanner",
        "trivy",
        "testssl",
        "sslscan",
        "whatweb",
    }
    mac = replace(
        system("darwin", present | {"nuclei"}), browser_ready=False, install_method="uv", python="/py"
    )

    plan = build_plan(mac)

    assert [step.argv for step in plan.steps] == [
        ("uv", "tool", "install", "--force", f"bearscan[browser]=={__version__}"),
        ("/py", "-m", "playwright", "install", "chromium"),
    ]


def test_should_use_kali_chromium_package_instead_of_a_browser_download() -> None:
    kali = replace(system("linux", {"apt-get"}, apt={"chromium"}), browser_ready=False, install_method="pipx")

    browser_steps = [step.argv for step in build_plan(kali).steps if step.tools == ("playwright",)]

    assert browser_steps == [
        ("pipx", "inject", "bearscan", "playwright"),
        ("sudo", "apt-get", "install", "-y", "chromium"),
    ]


@pytest.mark.parametrize(
    ("prefix", "method"),
    [
        ("/home/kali/.local/share/uv/tools/bearscan", "uv"),
        ("/home/kali/.local/share/pipx/venvs/bearscan", "pipx"),
        ("/usr/lib/python3", "pip"),
    ],
)
def test_should_detect_how_bearscan_was_installed(prefix: str, method: str) -> None:
    assert detect_install_method(prefix) == method


def pypi(version: str) -> httpx.MockTransport:
    return httpx.MockTransport(lambda _: httpx.Response(200, json={"info": {"version": version}}))


def test_should_compare_release_versions_numerically() -> None:
    assert is_newer("0.10.0", "0.9.9")
    assert not is_newer("0.3.0", "0.3.0")
    assert latest_version(transport=pypi("1.2.3")) == "1.2.3"


def test_should_upgrade_with_the_installing_tool_when_a_newer_release_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr("bearscan.cli.update_command.latest_version", lambda: "99.0.0")
    monkeypatch.setattr("bearscan.cli.update_command.detect_install_method", lambda: "uv")
    monkeypatch.setattr("bearscan.cli.update_command.shutil.which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("bearscan.cli.update_command.run_interactive", lambda argv: calls.append(argv) or 0)
    monkeypatch.setattr("bearscan.cli.update_command.installed_version", lambda: "99.0.0")

    result = CliRunner().invoke(app, ["update"], env={"COLUMNS": "200", "NO_COLOR": "1"})

    assert result.exit_code == 0, result.output
    assert calls[0][:6] == ["/usr/bin/uv", "tool", "install", "--force", "--refresh-package", "bearscan"]
    assert calls[0][6] in ("bearscan@latest", "bearscan[browser]@latest")
    assert "Updated to bearscan 99.0.0" in result.stdout


def test_should_only_report_when_check_flag_is_set_or_already_current(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "bearscan.cli.update_command.run_interactive", lambda argv: pytest.fail("must not run")
    )
    monkeypatch.setattr("bearscan.cli.update_command.latest_version", lambda: "99.0.0")
    checked = CliRunner().invoke(app, ["update", "--check"], env={"COLUMNS": "200"})
    monkeypatch.setattr("bearscan.cli.update_command.latest_version", lambda: __version__)
    current = CliRunner().invoke(app, ["update"], env={"COLUMNS": "200"})

    assert "99.0.0 is available" in checked.stdout
    assert "is up to date" in current.stdout


@pytest.mark.parametrize(("marker", "method"), [("uv-receipt.toml", "uv"), ("pipx_metadata.json", "pipx")])
def test_should_detect_installer_from_its_receipt_in_custom_directories(
    tmp_path: Path, marker: str, method: str
) -> None:
    (tmp_path / marker).write_text("", encoding="utf-8")

    assert detect_install_method(str(tmp_path)) == method


def test_should_fail_when_the_upgrade_left_the_old_version_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("bearscan.cli.update_command.latest_version", lambda: "99.0.0")
    monkeypatch.setattr("bearscan.cli.update_command.detect_install_method", lambda: "uv")
    monkeypatch.setattr("bearscan.cli.update_command.shutil.which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("bearscan.cli.update_command.run_interactive", lambda argv: 0)
    monkeypatch.setattr("bearscan.cli.update_command.installed_version", lambda: "0.0.1")

    result = CliRunner().invoke(app, ["update"], env={"COLUMNS": "200", "NO_COLOR": "1"})

    assert result.exit_code == 1
    assert "still installed" in result.stdout


def test_should_leave_formulas_homebrew_lacks_out_of_the_brew_command() -> None:
    mac = replace(system("darwin", {"brew"}), brew_has=lambda formula: formula not in {"trivy", "nuclei"})

    plan = build_plan(mac)

    assert "trivy" not in plan.steps[0].argv
    assert plan.manual == ("trivy", "nuclei")


def test_should_add_libatomic_before_playwright_chromium_on_ubuntu() -> None:
    ubuntu = replace(
        system("linux", {"apt-get"}, root=True), browser_ready=False, install_method="pipx", python="/py"
    )

    browser_steps = [step.argv for step in build_plan(ubuntu).steps if step.tools == ("playwright",)]

    assert browser_steps == [
        ("pipx", "inject", "bearscan", "playwright"),
        ("apt-get", "install", "-y", "libatomic1"),
        ("/py", "-m", "playwright", "install", "--with-deps", "chromium"),
    ]
