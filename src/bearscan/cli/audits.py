from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

import typer
from rich.console import Console
from rich.text import Text

from bearscan.adapters.execution import Toolbox
from bearscan.adapters.web import validate_target_url
from bearscan.agents.container import ContainerError, default_image, scan_in_container
from bearscan.agents.orchestrator import (
    AuditOptions,
    CallProfile,
    finish_code_run,
    local_profile,
    run_agent_scan,
    run_code_audit,
    run_url_audit,
    suppress_findings,
)
from bearscan.agents.planner_worker import AgentLimits
from bearscan.cli.observer import LineObserver, RichObserver, make_observer
from bearscan.core.ignore import IGNORE_FILE
from bearscan.core.run import ScanRun
from bearscan.llm.base import LLMProvider
from bearscan.llm.errors import LLMConfigError
from bearscan.llm.factory import LLAMA_BASE_URL, ProviderName, ProviderSettings, build_provider
from bearscan.llm.llama import RECOMMENDED_CONTEXT, server_context

USAGE_ERROR_EXIT = 2
RUNTIME_ERROR_EXIT = 1


@dataclass(frozen=True)
class ScanRequest:
    provider: ProviderSettings | None
    max_review: int
    use_docker: bool = False
    ignore_file: Path | None = None
    verify_secrets: bool = False
    deep_budget: int = 0
    agent: AgentLimits | None = None


def audit_path(console: Console, root: Path, request: ScanRequest) -> ScanRun:
    provider = _provider(console, request.provider)
    observer = make_observer(console)
    try:
        toolbox = Toolbox(verify_secrets=request.verify_secrets)
        profile = _call_profile(console, request.provider)
        options = AuditOptions(
            root, provider, request.max_review, toolbox, request.ignore_file, request.deep_budget, profile
        )
        if not request.use_docker:
            return run_code_audit(options, observer)
        run = _container_run(console, observer, request, root=root)
        # Why: the container returns tool findings only; deep analysis, ignore file, and review run here.
        return finish_code_run(run, options, observer)
    finally:
        observer.close()


def audit_url(console: Console, url: str, request: ScanRequest) -> ScanRun:
    try:
        target = validate_target_url(url)
    except ValueError as exc:
        exit_with_usage_error(console, str(exc))
    console.print(Text("Only check URLs you own or are authorized to test.", style="muted"))
    planner = _provider(console, request.provider) if request.agent else None
    observer = make_observer(console)
    try:
        if request.agent and planner:
            return run_agent_scan(target, planner, observer, request.agent, ignore_file=request.ignore_file)
        if not request.use_docker:
            return run_url_audit(target, observer, Toolbox(), request.ignore_file)
        run = _container_run(console, observer, request, url=target)
    finally:
        observer.close()
    findings, ignore_notes = suppress_findings(run.findings, request.ignore_file or Path(IGNORE_FILE))
    return run.model_copy(update={"findings": tuple(findings), "notes": run.notes + ignore_notes})


def exit_with_usage_error(console: Console, message: str) -> NoReturn:
    console.print(Text(message, style="warn"))
    raise typer.Exit(code=USAGE_ERROR_EXIT)


def _call_profile(console: Console, settings: ProviderSettings | None) -> CallProfile:
    if settings is None or settings.name is not ProviderName.LLAMA:
        return CallProfile()
    context = server_context(settings.base_url or LLAMA_BASE_URL)
    if context is not None and context < RECOMMENDED_CONTEXT:
        message = (
            f"llama.cpp gives each request {context} tokens of context; bearscan needs {RECOMMENDED_CONTEXT} "
            f"or more, so long prompts will fail. Restart it with `bearscan model serve` or "
            f"`llama-server --ctx-size {RECOMMENDED_CONTEXT}`."
        )
        console.print(Text(message, style="warn"))
    return local_profile(context)


def _provider(console: Console, settings: ProviderSettings | None) -> LLMProvider | None:
    if settings is None:
        return None
    try:
        return build_provider(settings)
    except LLMConfigError as exc:
        exit_with_usage_error(console, str(exc))


def _container_run(
    console: Console,
    observer: RichObserver | LineObserver,
    request: ScanRequest,
    root: Path | None = None,
    url: str | None = None,
) -> ScanRun:
    image = default_image()
    message = f"Running the scan in a local Kali container (image {image}, downloaded on first run)."
    console.print(Text(message, style="muted"))
    extra = ("--verify-secrets",) if request.verify_secrets else ()
    try:
        return scan_in_container(image, root=root, url=url, extra=extra, on_stage=observer.stage)
    except ContainerError as exc:
        console.print(Text(str(exc), style="warn"))
        raise typer.Exit(code=RUNTIME_ERROR_EXIT) from exc
