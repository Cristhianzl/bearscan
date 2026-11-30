import os
import platform
import shutil
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from bearscan.adapters.execution import install_hint
from bearscan.core.process import run_interactive
from bearscan.installer.download import InstallError
from bearscan.installer.plan import SPECS, InstallPlan, InstallStep, build_plan
from bearscan.installer.release import install_release_binary
from bearscan.installer.system import current_system
from bearscan.installer.whatweb import default_home, install_whatweb
from bearscan.report.theme import THEME

LOCAL_BIN = Path.home() / ".local" / "bin"


def setup(
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Install without asking first.")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Only show what would be installed.")] = False,
) -> None:
    """Install the external tools bearscan drives: gitleaks, trufflehog, semgrep, osv-scanner, and more."""
    console = Console(theme=THEME)
    plan = build_plan(current_system())
    console.print(build_plan_table(plan))
    if not plan.steps:
        if plan.manual:
            console.print(Text("bearscan cannot install these tools on this system.", style="warn"))
        else:
            console.print(Text("Every supported tool is installed.", style="ok"))
        return
    if dry_run or not (yes or typer.confirm("Run these install commands?", default=True)):
        return
    failed = [step for step in plan.steps if not _execute(console, step)]
    _report(console, failed)


def build_plan_table(plan: InstallPlan) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="heading", title="bearscan setup", title_justify="left")
    table.add_column("Tool", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("How", overflow="fold")
    for tool in plan.installed:
        table.add_row(tool, Text("installed", style="ok"), Text("-", style="muted"))
    for step in plan.steps:
        for tool in step.tools:
            table.add_row(tool, Text("will install", style="warn"), Text(step.summary))
    for tool in plan.manual:
        table.add_row(tool, Text("install manually", style="muted"), Text(install_hint(SPECS[tool])))
    return table


def _execute(console: Console, step: InstallStep) -> bool:
    console.print(Text(f"> {step.summary}", style="heading"))
    if step.download or step.ruby_source:
        try:
            if step.download:
                target = install_release_binary(step.tools[0], LOCAL_BIN, platform.machine())
            else:
                target = install_whatweb(LOCAL_BIN, default_home())
        except InstallError as exc:
            console.print(Text(str(exc), style="warn"))
            return False
        console.print(Text(f"Installed {target}", style="ok"))
        return True
    executable = shutil.which(step.argv[0])
    if executable is None:
        console.print(Text(f"{step.argv[0]} is not on PATH.", style="warn"))
        return False
    return run_interactive([executable, *step.argv[1:]]) == 0


def _report(console: Console, failed: list[InstallStep]) -> None:
    after = build_plan(current_system())
    missing = [tool for step in after.steps for tool in step.tools] + list(after.manual)
    if missing:
        console.print(Text(f"Still missing: {', '.join(dict.fromkeys(missing))}", style="warn"))
    else:
        console.print(Text("All supported tools are installed. Run `bearscan scan` to use them.", style="ok"))
    on_path = str(LOCAL_BIN) in os.environ.get("PATH", "").split(os.pathsep)
    installed_here = ("osv-scanner", "whatweb", "trufflehog", "trivy", "nuclei")
    if not on_path and any((LOCAL_BIN / name).exists() for name in installed_here):
        console.print(Text(f"Add {LOCAL_BIN} to PATH (for example with `pipx ensurepath`).", style="warn"))
    if failed:
        raise typer.Exit(code=1)
