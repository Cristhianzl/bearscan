from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.text import Text

from bearscan.cli.audits import exit_with_usage_error
from bearscan.core.ignore import FINGERPRINT, IGNORE_FILE, append_fingerprints
from bearscan.core.store import latest_run
from bearscan.report.terminal import format_location, is_dismissed
from bearscan.report.theme import THEME


def ignore(
    fingerprints: Annotated[
        list[str] | None, typer.Argument(help="Finding IDs to suppress, as shown in the JSON output.")
    ] = None,
    path: Annotated[
        Path | None,
        typer.Option(
            "--path",
            exists=True,
            file_okay=False,
            resolve_path=True,
            help="Repository whose .bearscanignore to update. Defaults to the current directory.",
        ),
    ] = None,
    dismissed: Annotated[
        bool,
        typer.Option(
            "--dismissed", help="Add every finding the reviewer dismissed in this repository's last run."
        ),
    ] = False,
    reason: Annotated[
        str, typer.Option("--reason", help="Note stored next to each fingerprint.")
    ] = "accepted",
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Suppress findings in future runs by recording them in .bearscanignore."""
    console = Console(theme=THEME)
    root = path or Path.cwd().resolve()
    target = root / IGNORE_FILE
    if dismissed:
        items = _dismissed(console, root)
    else:
        items = [(fingerprint, reason) for fingerprint in fingerprints or []]
        invalid = [fingerprint for fingerprint, _ in items if not FINGERPRINT.match(fingerprint)]
        if not items or invalid:
            exit_with_usage_error(console, "Pass finding IDs (16 hex characters) or --dismissed.")
    if not items:
        console.print(Text("Nothing to add.", style="muted"))
        return
    if dismissed and not yes and not typer.confirm(f"Add {len(items)} findings to {target}?", default=True):
        return
    added = append_fingerprints(target, items)
    console.print(
        Text(f"Added {added} findings to {target} ({len(items) - added} were already there).", style="ok")
    )


def _dismissed(console: Console, root: Path) -> list[tuple[str, str]]:
    run = latest_run(str(root))
    if run is None:
        exit_with_usage_error(console, f"No saved run for {root}. Run `bearscan scan` there first.")
    picked = [finding for finding in run.findings if is_dismissed(finding) and not finding.suppressed]
    items: list[tuple[str, str]] = []
    for finding in picked:
        review = finding.review
        rationale = review.rationale if review is not None else ""
        reviewer = review.reviewer if review is not None else "reviewer"
        console.print(
            Text.assemble(
                (f"{finding.id}  ", "muted"), finding.title, (f"  {format_location(finding)}", "muted")
            )
        )
        items.append((finding.id, f"dismissed by {reviewer}: {rationale}"))
    return items
