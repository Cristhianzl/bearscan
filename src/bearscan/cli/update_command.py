import shutil
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from bearscan import __version__
from bearscan.core.process import run_interactive
from bearscan.installer.self_install import browser_installed, detect_install_method, upgrade_command
from bearscan.installer.versions import VersionCheckError, installed_version, is_newer, latest_version
from bearscan.report.theme import THEME

RUNTIME_ERROR_EXIT = 1


def update(
    check: Annotated[
        bool, typer.Option("--check", help="Only report whether a newer version exists.")
    ] = False,
) -> None:
    """Upgrade bearscan to the latest release, using the tool that installed it (uv, pipx, or pip)."""
    console = Console(theme=THEME)
    try:
        latest = latest_version()
    except VersionCheckError as exc:
        console.print(Text(str(exc), style="warn"))
        raise typer.Exit(code=RUNTIME_ERROR_EXIT) from exc
    if not is_newer(latest):
        console.print(Text(f"bearscan {__version__} is up to date (latest release: {latest}).", style="ok"))
        return
    method = detect_install_method()
    command = upgrade_command(method, with_browser=browser_installed())
    console.print(
        Text(f"bearscan {latest} is available (you have {__version__}). Upgrade with: {' '.join(command)}")
    )
    if check:
        return
    executable = shutil.which(command[0])
    if executable is None or run_interactive([executable, *command[1:]]) != 0:
        console.print(Text(f"The upgrade did not finish. Run it yourself: {' '.join(command)}", style="warn"))
        raise typer.Exit(code=RUNTIME_ERROR_EXIT)
    installed = installed_version()
    if installed != latest:
        message = (
            f"The upgrade command finished, but bearscan {installed} is still installed. Right after a "
            "release, PyPI can serve the old package list for a few minutes, so try again later. If bearscan "
            "came from a local folder or git, reinstall from PyPI, for example: "
            f"uv tool install --force bearscan=={latest}"
        )
        console.print(Text(message, style="warn"))
        raise typer.Exit(code=RUNTIME_ERROR_EXIT)
    console.print(Text(f"Updated to bearscan {latest}.", style="ok"))
