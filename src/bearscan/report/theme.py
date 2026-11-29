from rich.text import Text
from rich.theme import Theme

from bearscan.core.models import Finding
from bearscan.core.severity import Severity, Verdict

# Why: named ANSI colors degrade cleanly on 16-color terminals (Linux tty, SSH, Kali's QTerminal).
THEME = Theme(
    {
        "sev.critical": "bold white on red",
        "sev.high": "bold red",
        "sev.medium": "bold yellow",
        "sev.low": "cyan",
        "sev.info": "dim",
        "verdict.true_positive": "bold red",
        "verdict.false_positive": "dim",
        "verdict.uncertain": "yellow",
        "verdict.none": "dim italic",
        "muted": "dim",
        "ok": "bold green",
        "warn": "yellow",
        "heading": "bold",
        "bear": "bold yellow",
    }
)

VERDICT_LABELS = {
    Verdict.TRUE_POSITIVE: "likely real",
    Verdict.FALSE_POSITIVE: "false positive",
    Verdict.UNCERTAIN: "uncertain",
}


def severity_badge(severity: Severity) -> Text:
    return Text(f" {severity.value.upper()} ", style=f"sev.{severity.value}")


def verdict_text(finding: Finding) -> Text:
    if finding.review is None:
        return Text("not reviewed", style="verdict.none")
    verdict = finding.review.verdict
    label = f"{VERDICT_LABELS[verdict]} ({finding.review.confidence:.0%})"
    return Text(label, style=f"verdict.{verdict.value}")
