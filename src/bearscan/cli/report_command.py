from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from bearscan.cli.audits import exit_with_usage_error
from bearscan.core.store import latest_run, load_run
from bearscan.report.pdf import write_pdf
from bearscan.report.theme import THEME


def report(
    pdf: Annotated[Path, typer.Option("--pdf", dir_okay=False, help="Write the executive PDF report here.")],
    run_id: Annotated[
        str | None,
        typer.Option("--run", help="Run ID to report on. Defaults to the latest run of the target."),
    ] = None,
    path: Annotated[
        Path | None,
        typer.Option(
            "--path",
            exists=True,
            file_okay=False,
            resolve_path=True,
            help="Repository whose latest run to use.",
        ),
    ] = None,
    url: Annotated[str | None, typer.Option("--url", help="URL whose latest run to use.")] = None,
) -> None:
    """Turn a saved run into an executive PDF report with OWASP and compliance mapping."""
    console = Console(theme=THEME)
    target = url or str(path or Path.cwd().resolve())
    run = load_run(run_id) if run_id else latest_run(target)
    if run is None:
        exit_with_usage_error(
            console, f"No saved run found for {run_id or target}. Run `bearscan scan` first."
        )
    write_pdf(run, pdf)
    console.print(Text(f"Report for run {run.run_id} written to {pdf}", style="ok"))
