import shutil
from typing import Annotated

import typer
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
DEFAULT_CTX = 8192
DEFAULT_UBATCH = 256
INSTALL_HINT = (
    "llama-server not found. Install llama.cpp: `brew install llama.cpp` (macOS) or build it from source."
)

model_app = typer.Typer(name="model", no_args_is_help=True, help="Run a local GGUF model for --llm llama.")


def build_serve_argv(server: str, spec: ModelSpec, host: str, port: int, ctx: int, ubatch: int) -> list[str]:
    # Why: flash attention and a small physical batch keep the Metal/GPU compute buffer small, so a 20+ GB
    # model still runs inference on a tight-memory laptop instead of failing with a Metal "Compute error".
    return [
        server, "-hf", spec.hf_ref, "--host", host, "--port", str(port),
        "--ctx-size", str(ctx), "--ubatch-size", str(ubatch), "-fa", "on",
    ]  # fmt: skip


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
    ctx: Annotated[int, typer.Option("--ctx-size", min=512, help="Context window size.")] = DEFAULT_CTX,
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
    raise typer.Exit(code=run_interactive(build_serve_argv(server, spec, host, port, ctx, ubatch)))
