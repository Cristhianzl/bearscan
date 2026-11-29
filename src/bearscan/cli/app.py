import os
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from bearscan import __version__
from bearscan.agents.reviewer import DEFAULT_MAX_FINDINGS
from bearscan.cli.audits import audit_path, audit_url, exit_with_usage_error
from bearscan.cli.setup_command import setup
from bearscan.core.store import save_run
from bearscan.llm.factory import ProviderName, ProviderSettings
from bearscan.report.terminal import render_run
from bearscan.report.theme import THEME

API_KEY_ENV = "BEARSCAN_LLM_API_KEY"

app = typer.Typer(name="bearscan", no_args_is_help=True, add_completion=False)


def _show_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def cli(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_show_version, is_eager=True, help="Show the version and exit."),
    ] = False,
) -> None:
    """Defensive AppSec audit for code and environments you own."""


@app.command()
def scan(
    path: Annotated[
        Path | None,
        typer.Option(
            "--path",
            exists=True,
            file_okay=False,
            resolve_path=True,
            help="Local repository to audit. Defaults to the current directory.",
        ),
    ] = None,
    url: Annotated[
        str | None,
        typer.Option(
            "--url", help="Dev or staging URL you own, checked with the installed TLS and web tools."
        ),
    ] = None,
    review: Annotated[
        bool, typer.Option("--review/--no-review", help="Let an LLM triage the findings.")
    ] = True,
    llm: Annotated[
        ProviderName, typer.Option("--llm", envvar="BEARSCAN_LLM_PROVIDER", help="Reviewer backend.")
    ] = (ProviderName.CLAUDE_CODE),
    model: Annotated[
        str | None, typer.Option("--model", envvar="BEARSCAN_LLM_MODEL", help="Reviewer model.")
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option(
            "--llm-base-url", envvar="BEARSCAN_LLM_BASE_URL", help="Endpoint for ollama or litellm."
        ),
    ] = None,
    max_review: Annotated[
        int, typer.Option("--max-review", min=1, max=500, help="Most findings sent to the reviewer.")
    ] = DEFAULT_MAX_FINDINGS,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the run as JSON instead of the report.")
    ] = False,
    docker: Annotated[
        bool,
        typer.Option(
            "--docker", help="Run the tools inside the bearscan Kali image; the LLM review still runs here."
        ),
    ] = False,
) -> None:
    """Audit a local repository or a URL you own, using every supported tool that is installed."""
    console = Console(theme=THEME, stderr=as_json)
    if path is not None and url is not None:
        exit_with_usage_error(console, "Pass either --path or --url, not both.")
    if url is not None:
        run = audit_url(console, url, docker)
    else:
        settings = ProviderSettings(
            name=llm, model=model, base_url=base_url, api_key=os.environ.get(API_KEY_ENV)
        )
        target = path or Path.cwd().resolve()
        run = audit_path(console, target, settings if review else None, max_review, docker)
    saved_to = save_run(run)
    if as_json:
        typer.echo(run.model_dump_json(indent=2))
    else:
        render_run(console, run, saved_to)


app.command()(setup)


def main() -> None:
    app()
