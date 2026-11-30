import contextlib
import shutil
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import httpx
import typer
from platformdirs import user_data_dir
from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from bearscan.core.process import run_interactive
from bearscan.llm.models import DEFAULT_ALIAS, KNOWN_MODELS, ModelSpec, UnknownModelError, resolve_model
from bearscan.report.theme import THEME

LLAMA_SERVER = "llama-server"
DEFAULT_PORT = 8080
DEFAULT_HOST = "127.0.0.1"
DEFAULT_UBATCH = 256
HEALTH_TIMEOUT_S = 2.0
HEALTH_INTERVAL_S = 1.0
STARTUP_TIMEOUT_S = 900.0
TERMINATE_GRACE_S = 10.0
SERVER_LOG_NAME = "llama-server.log"
INSTALL_HINT = (
    "llama-server not found. Install llama.cpp: `brew install llama.cpp` (macOS) or build it from source."
)

model_app = typer.Typer(name="model", no_args_is_help=True, help="Run a local GGUF model for --llm llama.")


def build_serve_argv(server: str, spec: ModelSpec, host: str, port: int, ctx: int, ubatch: int) -> list[str]:
    # Why: flash attention and a small ubatch keep the Metal compute buffer small enough for laptops; one slot
    # keeps the whole window, and --no-mmproj skips the vision projector -hf loads that triage never uses.
    argv = [
        server, "-hf", spec.hf_ref, "--host", host, "--port", str(port),
        "--ctx-size", str(ctx), "--parallel", "1", "--ubatch-size", str(ubatch), "-fa", "on", "--no-mmproj",
    ]  # fmt: skip
    if spec.cache_type is not None:
        argv += ["--cache-type-k", spec.cache_type, "--cache-type-v", spec.cache_type]
    return argv


def _server_is_up(base_url: str) -> bool:
    try:
        response = httpx.get(f"{base_url}/models", timeout=HEALTH_TIMEOUT_S)
    except httpx.HTTPError:
        return False
    return response.status_code == httpx.codes.OK


def _wait_for_health(base_url: str, timeout_s: float) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _server_is_up(base_url):
            return True
        time.sleep(HEALTH_INTERVAL_S)
    return False


def _terminate(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=TERMINATE_GRACE_S)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


@contextlib.contextmanager
def local_llama_server(model_alias: str, base_url: str, console: Console) -> Iterator[None]:
    """Serve a local model for the block, then stop it; reuse a server already answering at base_url."""
    if _server_is_up(base_url):
        console.print(Text(f"Reusing the llama.cpp server already at {base_url}.", style="muted"))
        yield
        return
    try:
        spec = resolve_model(model_alias)
    except UnknownModelError as exc:
        console.print(Text(str(exc), style="warn"))
        raise typer.Exit(code=2) from exc
    server = shutil.which(LLAMA_SERVER)
    if server is None:
        console.print(Text(INSTALL_HINT, style="warn"))
        raise typer.Exit(code=1)
    split = urlsplit(base_url)
    host, port = split.hostname or DEFAULT_HOST, split.port or DEFAULT_PORT
    log_dir = Path(user_data_dir("bearscan", appauthor=False))
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / SERVER_LOG_NAME
    if spec.uncensored:
        console.print(
            Text(
                f"'{spec.alias}' is an uncensored/abliterated model; use it only for your own code.",
                style="warn",
            )
        )
    console.print(
        Text(
            f"Starting llama.cpp for {spec.hf_ref} (first run downloads ~{spec.approx_gb:.0f} GB).",
            style="muted",
        )
    )
    handle = log_file.open("w", encoding="utf-8")
    process = subprocess.Popen(  # noqa: S603
        build_serve_argv(server, spec, host, port, spec.ctx, DEFAULT_UBATCH),
        stdout=handle,
        stderr=subprocess.STDOUT,
    )
    try:
        if not _wait_for_health(base_url, STARTUP_TIMEOUT_S):
            console.print(Text(f"The local server did not become ready; see {log_file}.", style="warn"))
            raise typer.Exit(code=1)
        console.print(Text(f"Local server ready at {base_url}.", style="muted"))
        yield
    finally:
        _terminate(process)
        handle.close()
        console.print(Text("Stopped the local server.", style="muted"))


@model_app.command("list")
def list_models() -> None:
    """Show the local models bearscan knows how to download and serve."""
    console = Console(theme=THEME)
    table = Table(
        box=box.SIMPLE_HEAD, header_style="heading", title="bearscan local models", title_justify="left"
    )
    table.add_column("Alias", no_wrap=True)
    table.add_column("Size", no_wrap=True)
    table.add_column("Model")
    for alias, spec in KNOWN_MODELS.items():
        name = Text(alias)
        if alias == DEFAULT_ALIAS:
            name.append("  (default)", style="ok")
        if spec.uncensored:
            name.append("  uncensored", style="warn")
        table.add_row(name, f"~{spec.approx_gb:.0f} GB", Text(spec.summary))
    console.print(table)
    console.print(
        Text("Serve one with `bearscan model serve --model <alias>`, then scan with `--llm llama`.")
    )


@model_app.command("serve")
def serve(
    model: Annotated[
        str, typer.Option("--model", "-m", help="Model alias from `bearscan model list`.")
    ] = DEFAULT_ALIAS,
    port: Annotated[int, typer.Option("--port", help="Port for the local server.")] = DEFAULT_PORT,
    host: Annotated[str, typer.Option("--host", help="Host to bind the local server to.")] = DEFAULT_HOST,
    ctx: Annotated[
        int | None, typer.Option("--ctx-size", min=512, help="Context window size (default: the model's).")
    ] = None,
    ubatch: Annotated[
        int,
        typer.Option("--ubatch", min=16, help="Physical batch size; lower it if you hit a compute error."),
    ] = DEFAULT_UBATCH,
) -> None:
    """Download (first run) and serve a local GGUF model with llama.cpp for --llm llama."""
    console = Console(theme=THEME)
    try:
        spec = resolve_model(model)
    except UnknownModelError as exc:
        console.print(Text(str(exc), style="warn"))
        raise typer.Exit(code=2) from exc
    server = shutil.which(LLAMA_SERVER)
    if server is None:
        console.print(Text(INSTALL_HINT, style="warn"))
        raise typer.Exit(code=1)
    if spec.uncensored:
        console.print(
            Text(
                f"'{spec.alias}' is an uncensored/abliterated model; use it only for your own code.",
                style="warn",
            )
        )
    console.print(
        Text(
            f"Serving {spec.hf_ref} on http://{host}:{port} (first run downloads ~{spec.approx_gb:.0f} GB).",
            style="muted",
        )
    )
    console.print(Text("In another terminal: bearscan scan --llm llama", style="muted"))
    raise typer.Exit(
        code=run_interactive(build_serve_argv(server, spec, host, port, ctx or spec.ctx, ubatch))
    )
