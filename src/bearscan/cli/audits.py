from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.text import Text

from bearscan.adapters.web import validate_target_url
from bearscan.agents.orchestrator import AuditOptions, run_code_audit, run_url_audit
from bearscan.cli.observer import RichObserver
from bearscan.core.run import ScanRun
from bearscan.llm.errors import LLMConfigError
from bearscan.llm.factory import ProviderSettings, build_provider

USAGE_ERROR_EXIT = 2


def audit_path(console: Console, root: Path, settings: ProviderSettings | None, max_review: int) -> ScanRun:
    provider = None
    if settings is not None:
        try:
            provider = build_provider(settings)
        except LLMConfigError as exc:
            exit_with_usage_error(console, str(exc))
    observer = RichObserver(console)
    try:
        return run_code_audit(AuditOptions(root=root, provider=provider, max_review=max_review), observer)
    finally:
        observer.close()


def audit_url(console: Console, url: str) -> ScanRun:
    try:
        target = validate_target_url(url)
    except ValueError as exc:
        exit_with_usage_error(console, str(exc))
    console.print(Text("Only check URLs you own or are authorized to test.", style="muted"))
    observer = RichObserver(console)
    try:
        return run_url_audit(target, observer)
    finally:
        observer.close()


def exit_with_usage_error(console: Console, message: str) -> NoReturn:
    console.print(Text(message, style="warn"))
    raise typer.Exit(code=USAGE_ERROR_EXIT)
