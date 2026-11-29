from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.text import Text

from bearscan.adapters.web import validate_target_url
from bearscan.agents.container import ContainerError, default_image, scan_in_container
from bearscan.agents.orchestrator import AuditOptions, review_findings, run_code_audit, run_url_audit
from bearscan.cli.observer import LineObserver, RichObserver, make_observer
from bearscan.core.run import ScanRun
from bearscan.llm.base import LLMProvider
from bearscan.llm.errors import LLMConfigError
from bearscan.llm.factory import ProviderSettings, build_provider

USAGE_ERROR_EXIT = 2
RUNTIME_ERROR_EXIT = 1


def audit_path(
    console: Console, root: Path, settings: ProviderSettings | None, max_review: int, use_docker: bool
) -> ScanRun:
    provider = _provider(console, settings)
    observer = make_observer(console)
    try:
        if not use_docker:
            return run_code_audit(AuditOptions(root=root, provider=provider, max_review=max_review), observer)
        run = _container_run(console, observer, root=root)
        review = review_findings(run.findings, provider, max_review, observer)
    finally:
        observer.close()
    return run.model_copy(
        update={
            "findings": review.findings,
            "reviewer": review.reviewer,
            "reviewed": review.reviewed,
            "review_cost_usd": review.cost_usd,
            "notes": run.notes + review.notes,
        }
    )


def audit_url(console: Console, url: str, use_docker: bool) -> ScanRun:
    try:
        target = validate_target_url(url)
    except ValueError as exc:
        exit_with_usage_error(console, str(exc))
    console.print(Text("Only check URLs you own or are authorized to test.", style="muted"))
    observer = make_observer(console)
    try:
        if use_docker:
            return _container_run(console, observer, url=target)
        return run_url_audit(target, observer)
    finally:
        observer.close()


def exit_with_usage_error(console: Console, message: str) -> NoReturn:
    console.print(Text(message, style="warn"))
    raise typer.Exit(code=USAGE_ERROR_EXIT)


def _provider(console: Console, settings: ProviderSettings | None) -> LLMProvider | None:
    if settings is None:
        return None
    try:
        return build_provider(settings)
    except LLMConfigError as exc:
        exit_with_usage_error(console, str(exc))


def _container_run(
    console: Console, observer: RichObserver | LineObserver, root: Path | None = None, url: str | None = None
) -> ScanRun:
    image = default_image()
    message = f"Running the scan in a local Kali container (image {image}, downloaded on first run)."
    console.print(Text(message, style="muted"))
    try:
        return scan_in_container(image, root=root, url=url, on_stage=observer.stage)
    except ContainerError as exc:
        console.print(Text(str(exc), style="warn"))
        raise typer.Exit(code=RUNTIME_ERROR_EXIT) from exc
