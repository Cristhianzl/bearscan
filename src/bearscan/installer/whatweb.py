import os
import shlex
import shutil
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

from platformdirs import user_data_dir

from bearscan.core.process import Runner, run_command
from bearscan.installer.download import EXECUTABLE_MODE, InstallError

REPOSITORY = "https://github.com/urbanadventurer/WhatWeb"
TAG = "v0.6.4"
# Why: a tag can be moved; the commit pins exactly the code that was reviewed for this release.
COMMIT = "d279d93042d034f3fd29d5a893d44ccc0595d3f8"
# Why: WhatWeb needs these gems, and current Ruby no longer bundles getoptlong or resolv-replace.
GEMS = ("addressable", "getoptlong", "resolv-replace")
STEP_TIMEOUT_S = 600.0


def default_home() -> Path:
    return Path(user_data_dir("bearscan", appauthor=False)) / "whatweb"


def install_whatweb(
    bin_dir: Path,
    home: Path,
    which: Callable[[str], str | None] = shutil.which,
    runner: Runner = run_command,
) -> Path:
    git, brew = which("git"), which("brew")
    if git is None or brew is None:
        raise InstallError("Building WhatWeb needs git and Homebrew on PATH.")
    ruby_bin = Path(_output(runner, [brew, "--prefix", "ruby"], home.parent)) / "bin"
    if not (ruby_bin / "ruby").exists():
        raise InstallError("Homebrew Ruby is not installed; run `brew install ruby` first.")
    home.mkdir(parents=True, exist_ok=True)
    source = _checkout(runner, git, home)
    gems = home / "gems"
    env = {**os.environ, "GEM_HOME": str(gems)}
    _run(runner, [str(ruby_bin / "gem"), "install", "--no-document", *GEMS], home, env)
    return _write_wrapper(bin_dir, ruby_bin / "ruby", source, gems)


def _checkout(runner: Runner, git: str, home: Path) -> Path:
    source = home / f"WhatWeb-{TAG}"
    if not source.exists():
        staging = Path(tempfile.mkdtemp(dir=home, prefix=".clone-"))
        clone = [git, "clone", "--quiet", "--depth", "1", "--branch", TAG, REPOSITORY, str(staging / "src")]
        _run(runner, clone, home, os.environ)
        (staging / "src").replace(source)
        staging.rmdir()
    if _output(runner, [git, "-C", str(source), "rev-parse", "HEAD"], home) != COMMIT:
        raise InstallError(
            f"WhatWeb {TAG} in {source} is not commit {COMMIT}; remove it and run setup again."
        )
    return source


def _write_wrapper(bin_dir: Path, ruby: Path, source: Path, gems: Path) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / "whatweb"
    script = (
        "#!/bin/sh\n"
        f"GEM_HOME={shlex.quote(str(gems))} GEM_PATH={shlex.quote(str(gems))} RUBYOPT=-W0 "
        f'exec {shlex.quote(str(ruby))} {shlex.quote(str(source / "whatweb"))} "$@"\n'
    )
    target.write_text(script, encoding="utf-8")
    target.chmod(EXECUTABLE_MODE)
    return target


def _run(runner: Runner, argv: list[str], cwd: Path, env: Mapping[str, str]) -> str:
    completed = runner(argv, "", cwd, env, STEP_TIMEOUT_S)
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()[-300:]
        raise InstallError(f"{Path(argv[0]).name} {argv[1]} failed: {detail}")
    return completed.stdout.strip()


def _output(runner: Runner, argv: list[str], cwd: Path) -> str:
    cwd.mkdir(parents=True, exist_ok=True)
    return _run(runner, argv, cwd, os.environ)
