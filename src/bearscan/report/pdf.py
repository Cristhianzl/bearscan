from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Flowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from bearscan.core.models import Finding
from bearscan.core.run import ScanRun
from bearscan.core.severity import Severity
from bearscan.report.compliance import ISO_27001, SOC_2, control_counts

BRAND = colors.HexColor("#1565C0")
GRID = colors.HexColor("#CFD8DC")
SEVERITY_COLORS = {
    Severity.CRITICAL: colors.HexColor("#B71C1C"),
    Severity.HIGH: colors.HexColor("#E53935"),
    Severity.MEDIUM: colors.HexColor("#F9A825"),
    Severity.LOW: colors.HexColor("#039BE5"),
    Severity.INFO: colors.HexColor("#90A4AE"),
}
OWASP_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
MAX_DETAILS = 25
MAX_TABLE_ROWS = 150
DISCLAIMER = (
    "This mapping relates findings to the stated purpose of each control. It helps prepare audit evidence; "
    "it is not an audit opinion or a certification."
)

STYLES = getSampleStyleSheet()
TITLE = ParagraphStyle("BearTitle", parent=STYLES["Title"], textColor=BRAND, alignment=0, fontSize=24)
H1 = ParagraphStyle("BearH1", parent=STYLES["Heading1"], textColor=BRAND, spaceBefore=10)
H2 = ParagraphStyle("BearH2", parent=STYLES["Heading3"], textColor=colors.black, spaceBefore=8)
BODY = ParagraphStyle("BearBody", parent=STYLES["BodyText"], fontSize=9, leading=12)
SMALL = ParagraphStyle("BearSmall", parent=BODY, fontSize=8, leading=10, textColor=colors.HexColor("#455A64"))
CODE = ParagraphStyle("BearCode", parent=SMALL, fontName="Courier", textColor=colors.black)


def write_pdf(run: ScanRun, path: Path) -> None:
    actionable = [finding for finding in run.findings if finding.actionable]
    story: list[Flowable] = [
        *_title_section(run, actionable),
        *_standards_section(actionable),
        PageBreak(),
        *_findings_section(actionable),
        *_details_section(actionable),
        PageBreak(),
        *_compliance_section(actionable),
        *_method_section(run),
    ]
    margin = 16 * mm
    document = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=margin,
        bottomMargin=margin,
        title=f"bearscan report: {run.target}",
        author="bearscan",
    )
    document.build(story)


def _title_section(run: ScanRun, actionable: Sequence[Finding]) -> list[Flowable]:
    counts = Counter(finding.severity for finding in actionable)
    severity_row = [Paragraph(f"<b>{s.value.upper()}</b><br/>{counts.get(s, 0)}", BODY) for s in Severity]
    severity_table = Table([severity_row], colWidths=[34 * mm] * len(Severity))
    severity_table.setStyle(
        TableStyle(
            [("BACKGROUND", (i, 0), (i, 0), SEVERITY_COLORS[s]) for i, s in enumerate(Severity)]
            + [("TEXTCOLOR", (0, 0), (-1, -1), colors.white), ("ALIGN", (0, 0), (-1, -1), "CENTER")]
        )
    )
    ran = (
        ", ".join(f"{t.name} ({t.findings})" for t in run.tools if t.state == "ran") or "built-in checks only"
    )
    review = f"{run.reviewed} findings triaged by {run.reviewer}" if run.reviewer else "not run"
    facts = [
        ["Target", escape(run.target)],
        ["Scan", f"{run.started_at:%Y-%m-%d %H:%M} UTC, run {run.run_id}, bearscan {run.tool_version}"],
        [
            "Scope",
            f"{run.files_scanned} files scanned, coverage {run.coverage}" if run.kind == "path" else "URL",
        ],
        ["Tools", escape(ran)],
        ["LLM review", escape(review)],
    ]
    top = [f for f in actionable if f.severity in (Severity.CRITICAL, Severity.HIGH)][:5]
    return [
        Paragraph("bearscan security report", TITLE),
        Paragraph("Defensive audit of code and environments you own", SMALL),
        Spacer(1, 6 * mm),
        severity_table,
        Spacer(1, 4 * mm),
        _grid([[Paragraph(f"<b>{k}</b>", BODY), Paragraph(v, BODY)] for k, v in facts], [30 * mm, 140 * mm]),
        Paragraph("Top risks", H1),
        *[
            Paragraph(f"<b>{f.severity.value.upper()}</b> {escape(f.title)}: {escape(_where(f))}", BODY)
            for f in top
        ],
        *([] if top else [Paragraph("No critical or high findings need action.", BODY)]),
    ]


def _standards_section(actionable: Sequence[Finding]) -> list[Flowable]:
    owasp = Counter(finding.owasp.split(":", 1)[0] for finding in actionable)
    rows = [[f"{code}:2025", name, str(owasp.get(code, 0))] for code, name in OWASP_2025.items()]
    extra = Counter(standard for finding in actionable for standard in finding.standards)
    flowables: list[Flowable] = [
        Paragraph("OWASP Top 10 2025", H1),
        _grid([["Category", "Name", "Findings"], *rows]),
    ]
    if extra:
        listing = [[label, str(count)] for label, count in sorted(extra.items())]
        flowables += [
            Paragraph("Other OWASP lists (API 2023, LLM, Agentic)", H2),
            _grid([["Label", "Findings"], *listing]),
        ]
    return flowables


def _findings_section(actionable: Sequence[Finding]) -> list[Flowable]:
    header = ["Severity", "Finding", "Location", "Labels", "Review"]
    rows = [
        [
            f.severity.value,
            Paragraph(escape(f.title), SMALL),
            Paragraph(escape(_where(f)), SMALL),
            Paragraph(escape(" ".join((f.cwe, f.owasp, *f.standards))), SMALL),
            f.review.verdict.value.replace("_", " ") if f.review else "-",
        ]
        for f in actionable[:MAX_TABLE_ROWS]
    ]
    table = _grid([header, *rows], [18 * mm, 58 * mm, 46 * mm, 32 * mm, 22 * mm])
    note = [Paragraph(f"Showing {MAX_TABLE_ROWS} of {len(actionable)} findings.", SMALL)]
    return [Paragraph("Findings", H1), table, *(note if len(actionable) > MAX_TABLE_ROWS else [])]


def _details_section(actionable: Sequence[Finding]) -> list[Flowable]:
    flowables: list[Flowable] = [Paragraph("Critical and high findings", H1)]
    for finding in [f for f in actionable if f.severity in (Severity.CRITICAL, Severity.HIGH)][:MAX_DETAILS]:
        fix = finding.review.fix if finding.review and finding.review.fix else finding.remediation
        flowables += [
            Paragraph(f"{finding.severity.value.upper()}: {escape(finding.title)}", H2),
            Paragraph(
                escape(
                    f"{_where(finding)}  |  {' | '.join((finding.cwe, finding.owasp, *finding.standards))}"
                ),
                SMALL,
            ),
            Paragraph(escape(finding.evidence.snippet.strip()[:300]), CODE),
            *([Paragraph(f"<b>Why:</b> {escape(finding.review.rationale)}", BODY)] if finding.review else []),
            Paragraph(f"<b>Fix:</b> {escape(fix)}", BODY),
        ]
    return flowables


def _compliance_section(actionable: Sequence[Finding]) -> list[Flowable]:
    iso, soc2 = control_counts(actionable)
    iso_rows = [[control, ISO_27001[control], str(count)] for control, count in iso.items()]
    soc2_rows = [[control, SOC_2[control], str(count)] for control, count in soc2.items()]
    return [
        Paragraph("Related compliance controls", H1),
        Paragraph(DISCLAIMER, SMALL),
        Paragraph("ISO/IEC 27001:2022 Annex A", H2),
        _grid([["Control", "Name", "Findings"], *iso_rows]),
        Paragraph("SOC 2 Trust Services Criteria (2017)", H2),
        _grid([["Criterion", "Name", "Findings"], *soc2_rows]),
    ]


def _method_section(run: ScanRun) -> list[Flowable]:
    tools = [[t.name, t.state, str(t.findings), Paragraph(escape(t.detail), SMALL)] for t in run.tools]
    suppressed = sum(finding.suppressed for finding in run.findings)
    dismissed = sum(1 for f in run.findings if f.review and not f.actionable and not f.suppressed)
    return [
        Paragraph("Methodology", H1),
        Paragraph(
            "Built-in rules and the external tools below ran without modifying the target. Findings "
            f"were merged across tools, {suppressed} were suppressed by the project's ignore file, and "
            f"{dismissed} were dismissed by the LLM reviewer; both stay in the JSON run for audit.",
            BODY,
        ),
        *([_grid([["Tool", "State", "Results", "Detail"], *tools])] if tools else []),
        *[Paragraph(escape(note), SMALL) for note in run.notes],
    ]


def _grid(rows: Sequence[Sequence[object]], widths: Sequence[float] | None = None) -> Table:
    table = Table([list(row) for row in rows], colWidths=list(widths) if widths else None, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.25, GRID),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ECEFF1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


def _where(finding: Finding) -> str:
    path = finding.location.path
    return path if "://" in path else f"{path}:{finding.location.line}"
