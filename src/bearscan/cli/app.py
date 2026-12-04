import contextlib
import os
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from bearscan import __version__
from bearscan.agents.planner_worker import DEFAULT_CHECKS, DEFAULT_ROUNDS, AgentLimits, AgentName
from bearscan.agents.reviewer import DEFAULT_MAX_FINDINGS
from bearscan.analysis.deep import DEFAULT_BUDGET as DEFAULT_DEEP_BUDGET
from bearscan.cli.audits import ScanRequest, audit_path, audit_url, exit_with_usage_error
from bearscan.cli.ignore_command import ignore
from bearscan.cli.model_command import local_llama_server, model_app
from bearscan.cli.report_command import report
from bearscan.cli.setup_command import setup
from bearscan.cli.update_command import update
from bearscan.core.severity import Severity
from bearscan.core.store import save_run
from bearscan.llm.factory import LLAMA_BASE_URL, ProviderName, ProviderSettings
from bearscan.llm.models import DEFAULT_ALIAS
from bearscan.report.sarif import write_sarif
from bearscan.report.terminal import render_run
from bearscan.report.theme import THEME

API_KEY_ENV = "BEARSCAN_LLM_API_KEY"
FINDINGS_EXIT = 3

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
    serve: Annotated[
        bool,
        typer.Option(
            "--serve",
            help="With --llm llama, start a local server for this scan and stop it after (model: --model).",
        ),
    ] = False,
    max_review: Annotated[
        int, typer.Option("--max-review", min=1, max=500, help="Most findings sent to the reviewer.")
    ] = DEFAULT_MAX_FINDINGS,
    deep: Annotated[
        bool,
        typer.Option(
            "--deep/--no-deep",
            help="Let the reviewer read each route, the code it calls, and auth modules (needs --review).",
        ),
    ] = True,
    deep_budget: Annotated[
        int,
        typer.Option("--deep-budget", min=1, max=500, help="Most triage and review units for deep analysis."),
    ] = DEFAULT_DEEP_BUDGET,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the run as JSON instead of the report.")
    ] = False,
    docker: Annotated[
        bool,
        typer.Option(
            "--docker", help="Run the tools inside the bearscan Kali image; the LLM review still runs here."
        ),
    ] = False,
    ignore_file: Annotated[
        Path | None,
        typer.Option(
            "--ignore-file", dir_okay=False, help="Ignore file to use instead of <repo>/.bearscanignore."
        ),
    ] = None,
    verify_secrets: Annotated[
        bool,
        typer.Option(
            "--verify-secrets",
            help="Let trufflehog check candidate secrets with their providers (sends them).",
        ),
    ] = False,
    sarif: Annotated[
        Path | None,
        typer.Option("--sarif", dir_okay=False, help="Also write the findings as SARIF 2.1.0 here."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on", help="Exit with code 3 when an actionable finding is this severe or worse."
        ),
    ] = None,
    agent: Annotated[
        AgentName | None,
        typer.Option("--agent", help="With --url, let the LLM choose more checks for the pages it found."),
    ] = None,
    agent_iterations: Annotated[
        int, typer.Option("--agent-iterations", min=1, max=20, help="Most times the agent plans new checks.")
    ] = DEFAULT_ROUNDS,
    agent_intents: Annotated[
        int, typer.Option("--agent-intents", min=1, max=20, help="Most checks the agent runs per plan.")
    ] = DEFAULT_CHECKS,
) -> None:
    """Audit a local repository or a URL you own, using every supported tool that is installed."""
    console = Console(theme=THEME, stderr=as_json)
    if path is not None and url is not None:
        exit_with_usage_error(console, "Pass either --path or --url, not both.")
    if serve and llm is not ProviderName.LLAMA:
        exit_with_usage_error(console, "--serve only works with --llm llama.")
    if serve and not review:
        exit_with_usage_error(console, "--serve needs the reviewer; drop --no-review.")
    if agent and (url is None or not review or docker):
        exit_with_usage_error(console, "--agent needs --url, and does not work with --no-review or --docker.")
    settings = ProviderSettings(name=llm, model=model, base_url=base_url, api_key=os.environ.get(API_KEY_ENV))
    budget = deep_budget if deep and review else 0
    provider = settings if review else None
    limits = AgentLimits(agent_iterations, agent_intents) if agent else None
    request = ScanRequest(provider, max_review, docker, ignore_file, verify_secrets, budget, limits)
    server: contextlib.AbstractContextManager[None] = (
        local_llama_server(model or DEFAULT_ALIAS, base_url or LLAMA_BASE_URL, console)
        if serve
        else contextlib.nullcontext()
    )
    with server:
        if url is not None:
            run = audit_url(console, url, request)
        else:
            run = audit_path(console, path or Path.cwd().resolve(), request)
    saved_to = save_run(run)
    if sarif is not None:
        write_sarif(run, sarif)
    if as_json:
        typer.echo(run.model_dump_json(indent=2))
    else:
        render_run(console, run, saved_to)
    if fail_on is not None and any(f.actionable and f.severity.rank <= fail_on.rank for f in run.findings):
        raise typer.Exit(code=FINDINGS_EXIT)


app.command()(setup)
app.command()(ignore)
app.command()(report)
app.command()(update)
app.add_typer(model_app, name="model")


def main() -> None:
    app()
