from collections.abc import Sequence
from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from bearscan.core.models import Finding
from bearscan.core.run import ScanRun, ToolStatus
from bearscan.core.severity import Severity, Verdict
from bearscan.report.theme import severity_badge, verdict_text

DETAIL_SEVERITIES = frozenset({Severity.CRITICAL, Severity.HIGH})
MAX_DETAILS = 10
TOOL_STYLES = {"ran": "ok", "failed": "warn", "missing": "muted", "skipped": "muted"}


def render_run(console: Console, run: ScanRun, saved_to: Path) -> None:
    actionable = [finding for finding in run.findings if finding.actionable]
    console.print(build_summary(run, actionable))
    if actionable:
        console.print(build_findings_table(actionable))
        for finding in [f for f in actionable if f.severity in DETAIL_SEVERITIES][:MAX_DETAILS]:
            console.print(build_detail(finding))
    else:
        console.print(Text("No actionable findings.", style="ok"))
    for note in run.notes:
        console.print(Text(f"note: {note}", style="muted"))
    for status in run.tools:
        if status.state != "ran":
            console.print(Text(f"{status.name}: {status.detail}", style=TOOL_STYLES[status.state]))
    console.print(Text(f"Run saved to {saved_to}", style="muted"))


def build_summary(run: ScanRun, actionable: Sequence[Finding]) -> Panel:
    counts = Text()
    for severity in Severity:
        counts.append_text(severity_badge(severity))
        counts.append(f" {sum(1 for f in actionable if f.severity is severity)}   ")
    rows = [Text.assemble(("Target    ", "muted"), run.target)]
    if run.kind == "path":
        rows.append(
            Text.assemble(
                ("Files     ", "muted"),
                f"{run.files_scanned} scanned, {run.files_skipped} skipped",
                ("   coverage ", "muted"),
                run.coverage,
            )
        )
        rows.append(
            Text.assemble(
                ("Review    ", "muted"),
                build_review_line(run, sum(1 for f in run.findings if is_dismissed(f))),
            )
        )
    if run.tools:
        rows.append(Text.assemble(("Tools     ", "muted"), build_tools_line(run.tools)))
    rows += [Text(), counts]
    return Panel(Group(*rows), title=Text("bearscan", style="heading"), title_align="left", box=box.ROUNDED)


def build_review_line(run: ScanRun, dismissed: int) -> Text:
    if run.review_error is not None:
        return Text(f"failed: {run.review_error}", style="warn")
    if run.reviewer is None:
        return Text("not run")
    cost = f", ~${run.review_cost_usd:.2f}" if run.review_cost_usd is not None else ""
    return Text(
        f"{run.reviewed} findings triaged by {run.reviewer}, {dismissed} dismissed as false positives{cost}"
    )


def build_tools_line(statuses: Sequence[ToolStatus]) -> Text:
    line = Text()
    for status in statuses:
        label = (
            f"{status.name} ({status.findings})" if status.state == "ran" else f"{status.name} {status.state}"
        )
        line.append(label, style=TOOL_STYLES[status.state])
        line.append("   ")
    return line


def build_findings_table(findings: Sequence[Finding]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="heading", expand=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Finding", ratio=3)
    table.add_column("Location", ratio=3, overflow="fold")
    table.add_column("Review", no_wrap=True)
    for finding in findings:
        table.add_row(
            severity_badge(finding.severity),
            Text.assemble(finding.title, (finding_tags(finding), "muted")),
            Text(format_location(finding)),
            verdict_text(finding),
        )
    return table


def build_detail(finding: Finding) -> Panel:
    rows = [Text(finding.evidence.snippet.strip(), style="muted")]
    if finding.review is not None and finding.review.rationale:
        rows.append(Text.assemble(("why  ", "heading"), finding.review.rationale))
    fix = finding.review.fix if finding.review is not None and finding.review.fix else finding.remediation
    rows.append(Text.assemble(("fix  ", "heading"), fix))
    if finding.related_rules:
        rows.append(Text.assemble(("also ", "heading"), (", ".join(finding.related_rules), "muted")))
    labels = " | ".join((finding.cwe, finding.owasp, *finding.standards))
    location = f"{format_location(finding)}   {labels}"
    return Panel(
        Group(*rows),
        title=Text.assemble(severity_badge(finding.severity), " ", finding.title),
        subtitle=Text(location, style="muted"),
        title_align="left",
        subtitle_align="left",
        box=box.ROUNDED,
    )


def format_location(finding: Finding) -> str:
    path = finding.location.path
    return path if "://" in path else f"{path}:{finding.location.line}"


def finding_tags(finding: Finding) -> str:
    tags: list[str] = [finding.file_role] if finding.file_role != "code" else []
    if finding.related_rules:
        tags.append(f"+{len(finding.related_rules)} rules")
    return f"  {' · '.join(tags)}" if tags else ""


def is_dismissed(finding: Finding) -> bool:
    return finding.review is not None and finding.review.verdict is Verdict.FALSE_POSITIVE
