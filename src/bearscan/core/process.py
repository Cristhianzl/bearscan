import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

Runner = Callable[[list[str], str, Path, Mapping[str, str], float], "subprocess.CompletedProcess[str]"]


def run_command(
    argv: list[str], stdin_text: str, cwd: Path, env: Mapping[str, str], timeout_s: float
) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(  # noqa: S603
        argv,
        input=stdin_text,
        cwd=cwd,
        env=dict(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
        check=False,
    )


def run_interactive(argv: Sequence[str]) -> int:
    # Why: installers prompt for sudo passwords and print progress, so they keep the user's terminal.
    return subprocess.run(list(argv), check=False).returncode  # noqa: S603
