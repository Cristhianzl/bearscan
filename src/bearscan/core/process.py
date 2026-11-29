import subprocess
from collections.abc import Callable, Mapping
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
