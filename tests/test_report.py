from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from bearscan.checks.engine import scan_text
from bearscan.checks.rules import load_rules
from bearscan.cli.app import app
from bearscan.core.run import ScanRun, ToolStatus
from bearscan.core.store import load_run, save_run
from bearscan.report.compliance import control_counts, related_controls
from bearscan.report.pdf import write_pdf

SOURCE = 'subprocess.run(cmd, shell=True)\neval(data)\nkey = "q8Zr2LxV9mTn4KpW7sYb"\n<script>x</script>\n'


def sample_run(target: str = "/repo") -> ScanRun:
    now = datetime.now(UTC)
    return ScanRun(
        run_id="20261129T000000Z-abcdef",
        tool_version="0.3.0",
        target=target,
        started_at=now,
        finished_at=now,
        files_scanned=3,
        files_skipped=0,
        coverage="complete",
        findings=tuple(scan_text(SOURCE, "app.py", load_rules())),
        reviewer=None,
        reviewed=0,
        review_cost_usd=None,
        notes=("Files ignored by .gitignore were not scanned.",),
        tools=(ToolStatus(name="semgrep", state="ran", findings=2),),
    )


def test_should_write_a_pdf_document_with_every_section(tmp_path: Path) -> None:
    target = tmp_path / "report.pdf"

    write_pdf(sample_run(), target)

    data = target.read_bytes()
    assert data.startswith(b"%PDF")
    assert len(data) > 2_000


def test_should_map_findings_to_iso_and_soc2_controls_by_owasp_category() -> None:
    findings = sample_run().findings
    injection = next(f for f in findings if f.owasp == "A05:2025")

    iso, soc2 = control_counts(findings)

    assert related_controls(injection) == (("A.8.28",), ("CC8.1",))
    assert iso["A.8.28"] >= 1
    assert sum(soc2.values()) == len(findings)


def test_should_load_runs_by_id_and_refuse_ids_that_are_not_run_ids(tmp_path: Path) -> None:
    save_run(sample_run(), tmp_path)

    assert load_run("20261129T000000Z-abcdef", tmp_path) is not None
    assert load_run("../../etc/passwd", tmp_path) is None


def test_should_render_report_for_the_latest_run_of_a_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bearscan.core.store.default_runs_dir", lambda: tmp_path / "runs")
    repo = tmp_path / "repo"
    repo.mkdir()
    save_run(sample_run(str(repo.resolve())), tmp_path / "runs")

    result = CliRunner().invoke(app, ["report", "--path", str(repo), "--pdf", str(tmp_path / "out.pdf")])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "out.pdf").read_bytes().startswith(b"%PDF")


def test_should_exit_with_usage_error_when_no_run_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bearscan.core.store.default_runs_dir", lambda: tmp_path / "runs")

    result = CliRunner().invoke(app, ["report", "--path", str(tmp_path), "--pdf", str(tmp_path / "out.pdf")])

    assert result.exit_code == 2
