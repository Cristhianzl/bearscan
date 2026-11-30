import subprocess
from pathlib import Path

import pytest
from support import ScriptedRunner, completed

from bearscan.installer.download import InstallError
from bearscan.installer.whatweb import COMMIT, GEMS, install_whatweb


def homebrew(tmp_path: Path, head: str = COMMIT) -> ScriptedRunner:
    prefix = tmp_path / "ruby"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "bin" / "ruby").write_text("", encoding="utf-8")

    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        if argv[1:] == ["--prefix", "ruby"]:
            return completed(f"{prefix}\n")
        if "clone" in argv:
            Path(argv[-1]).mkdir(parents=True)
        if "rev-parse" in argv:
            return completed(f"{head}\n")
        return completed()

    return ScriptedRunner(respond)


def which(name: str) -> str | None:
    return f"/usr/bin/{name}" if name in ("git", "brew") else None


def test_should_build_whatweb_from_pinned_commit_with_homebrew_ruby(tmp_path: Path) -> None:
    runner = homebrew(tmp_path)

    wrapper = install_whatweb(tmp_path / "bin", tmp_path / "home", which, runner)

    commands = [call[0] for call in runner.calls]
    assert any("--branch" in argv and "v0.6.4" in argv for argv in commands)
    assert [str(tmp_path / "ruby" / "bin" / "gem"), "install", "--no-document", *GEMS] in commands
    script = wrapper.read_text(encoding="utf-8")
    assert "GEM_HOME=" in script
    assert script.rstrip().endswith('WhatWeb-v0.6.4/whatweb "$@"')
    assert wrapper.stat().st_mode & 0o111


def test_should_refuse_a_checkout_that_is_not_the_pinned_commit(tmp_path: Path) -> None:
    runner = homebrew(tmp_path, head="0" * 40)

    with pytest.raises(InstallError, match="is not commit"):
        install_whatweb(tmp_path / "bin", tmp_path / "home", which, runner)

    assert not (tmp_path / "bin" / "whatweb").exists()


def test_should_require_git_and_homebrew(tmp_path: Path) -> None:
    with pytest.raises(InstallError, match="git and Homebrew"):
        install_whatweb(tmp_path / "bin", tmp_path / "home", lambda _: None, homebrew(tmp_path))
