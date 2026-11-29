import json
from pathlib import Path

import pytest
from support import AWS_KEY, OSV_REPORT, ScriptedRunner, completed, tool_context, write_tree

from bearscan.adapters.errors import ToolError
from bearscan.adapters.osv import NO_PACKAGES_NOTE, parse_osv_report, run_osv_scanner
from bearscan.adapters.semgrep import parse_semgrep_report, run_semgrep
from bearscan.checks.rules import load_rules
from bearscan.checks.sources import EvidenceReader
from bearscan.core.severity import Severity

MESSAGE = (
    "Detected calls to child_process from a function argument `req`. This could lead to a command "
    "injection if the input is user controllable."
)


def semgrep_result(check_id: str, path: str, line: int, **metadata: object) -> dict[str, object]:
    meta: dict[str, object] = {
        "category": "security",
        "cwe": ["CWE-78: Improper Neutralization of Special Elements used in an OS Command"],
        "owasp": ["A01:2017 - Injection", "A03:2021 - Injection"],
    }
    meta.update(metadata)
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": line, "col": 28, "offset": 64},
        "extra": {"message": MESSAGE, "severity": "ERROR", "metadata": meta, "lines": "requires login"},
    }


def semgrep_report(*results: dict[str, object], errors: int = 0) -> str:
    return json.dumps({"results": list(results), "errors": [{"message": "x"}] * errors, "paths": {}})


def test_should_map_owasp_and_cwe_and_mask_context_when_parsing_semgrep(tmp_path: Path) -> None:
    write_tree(tmp_path, {"app.js": f'const k = "{AWS_KEY}";\ncp.exec("ls " + req.query.dir);\n'})
    report = semgrep_report(semgrep_result("javascript.lang.security.detect-child-process", "app.js", 2))

    outcome = parse_semgrep_report(report, tmp_path, EvidenceReader(tmp_path, load_rules()))

    [finding] = outcome.findings
    assert finding.rule_id == "semgrep.javascript.lang.security.detect-child-process"
    assert finding.title == "Detected calls to child_process from a function argument `req`"
    assert (finding.severity, finding.cwe, finding.owasp) == (Severity.HIGH, "CWE-78", "A05:2025")
    assert finding.evidence.snippet == 'cp.exec("ls " + req.query.dir);'
    assert all(AWS_KEY not in line for line in finding.evidence.context)


def test_should_prefer_owasp_2025_label_when_semgrep_provides_one(tmp_path: Path) -> None:
    result = semgrep_result("r.x", "a.py", 1, owasp=["A03:2021 - Injection", "A05:2025 - Injection"])

    [finding] = parse_semgrep_report(semgrep_report(result), tmp_path, None).findings

    assert finding.owasp == "A05:2025"


def test_should_drop_secret_and_non_security_results_when_parsing_semgrep(tmp_path: Path) -> None:
    secret = semgrep_result("generic.secrets.security.detected-aws-access-key-id-value", "a.js", 1)
    style = semgrep_result("javascript.best-practice.no-var", "a.js", 2, category="best-practice")

    outcome = parse_semgrep_report(semgrep_report(secret, style, errors=2), tmp_path, None)

    assert outcome.findings == ()
    assert outcome.notes == ("semgrep could not fully analyze 2 files or rules.",)


def test_should_run_semgrep_offline_from_target_root_when_invoked(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed(stdout=semgrep_report()))

    run_semgrep(tool_context(str(tmp_path), runner, tmp_path / "work"))

    argv, cwd = runner.calls[0]
    assert cwd == tmp_path
    assert argv[argv.index("--metrics") + 1] == "off"
    assert "auto" not in argv


def test_should_raise_tool_error_when_semgrep_cannot_fetch_rules(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed(returncode=2, stderr="Failed to download configuration"))

    with pytest.raises(ToolError, match="Failed to download"):
        run_semgrep(tool_context(str(tmp_path), runner, tmp_path / "work"))


def test_should_ignore_evidence_paths_outside_root_when_reading_sources(tmp_path: Path) -> None:
    write_tree(tmp_path, {"outside.py": "x = 1\n", "root/app.py": "y = 2\n"})
    reader = EvidenceReader(tmp_path / "root", load_rules())

    assert reader("../outside.py", 1) is None
    assert reader("app.py", 5) is None
    assert reader("app.py", 1) is not None


def test_should_report_each_advisory_group_with_its_fixed_version_when_parsing_osv() -> None:
    findings = list(parse_osv_report(OSV_REPORT, Path("/repo")))

    first = findings[0]
    assert len(findings) == 2
    assert first.rule_id == "osv-scanner.ghsa-35jh-r3h4-6jhm"
    assert first.location.path == "package-lock.json"
    assert (first.severity, first.cwe, first.owasp) == (Severity.HIGH, "CWE-77", "A03:2025")
    assert first.remediation.startswith("Upgrade lodash to 4.17.21 or later.")
    assert "CVE-2021-23337" in first.remediation


def test_should_use_advisory_severity_when_cvss_score_is_missing() -> None:
    second = list(parse_osv_report(OSV_REPORT, Path("/repo")))[1]

    assert second.severity is Severity.MEDIUM
    assert second.cwe == "CWE-1395"
    assert second.remediation.startswith("No fixed release of lodash is listed yet.")


def test_should_return_note_when_osv_scanner_finds_no_lockfiles(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed(returncode=128))

    outcome = run_osv_scanner(tool_context(str(tmp_path), runner, tmp_path / "work"))

    assert outcome.findings == ()
    assert outcome.notes == (NO_PACKAGES_NOTE,)


def test_should_accept_vulnerabilities_exit_code_when_running_osv_scanner(tmp_path: Path) -> None:
    runner = ScriptedRunner(lambda _: completed(stdout=OSV_REPORT, returncode=1))

    outcome = run_osv_scanner(tool_context("/repo", runner, tmp_path / "work"))

    assert runner.calls[0][0][1:3] == ["scan", "source"]
    assert len(outcome.findings) == 2
