import json
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from support import ScriptedRunner, completed, tool_context

from bearscan.adapters.errors import ToolError
from bearscan.adapters.zap import ACTIVE_RULES, REPORT_NAME, build_plan, parse_zap_report, run_zap
from bearscan.core.severity import Severity

TARGET = "https://staging.example.com/"
XSS = {
    "pluginid": "40012",
    "alert": "Cross Site Scripting (Reflected)",
    "riskcode": "3",
    "cweid": "79",
    "solution": "<p>Encode output &amp; validate input.</p>",
    "instances": [
        {"uri": f"{TARGET}search?q=1&access_token=abc123", "method": "GET", "param": "q"},
        {"uri": f"{TARGET}z", "method": "GET", "param": "q"},
    ],
}
REPORT = json.dumps({"@version": "2.17.1", "site": [{"@name": TARGET, "alerts": [XSS]}]})


def zap_runner(workdir: Path, returncode: int = 0) -> ScriptedRunner:
    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        (workdir / REPORT_NAME).write_text(REPORT, encoding="utf-8")
        return completed(returncode=returncode, stderr="proxy failed")

    return ScriptedRunner(respond)


def job_types(workdir: Path, active: bool) -> list[str]:
    context = replace(tool_context(TARGET, zap_runner(workdir), workdir), active=active)
    run_zap(context)
    plan = json.loads((workdir / "zap-plan.yaml").read_text(encoding="utf-8"))
    return [job["type"] for job in plan["jobs"]]


def test_should_map_a_zap_alert_to_one_finding() -> None:
    (finding,) = parse_zap_report(REPORT)

    assert (finding.rule_id, finding.severity, finding.cwe) == ("zap.40012", Severity.HIGH, "CWE-79")
    assert finding.owasp == "A05:2025"
    assert finding.remediation == "Encode output & validate input."
    assert "abc123" not in finding.model_dump_json()


def test_should_use_a_generic_cwe_when_zap_has_none() -> None:
    report = {"site": [{"alerts": [{**XSS, "cweid": "-1", "riskcode": "0"}]}]}

    (finding,) = parse_zap_report(json.dumps(report))

    assert (finding.cwe, finding.severity) == ("CWE-16", Severity.INFO)


def test_should_attack_only_when_active_is_requested(tmp_path: Path) -> None:
    assert "activeScan" not in job_types(tmp_path / "passive", active=False)
    assert "activeScan" in job_types(tmp_path / "active", active=True)


def test_should_run_only_the_allowed_attacks_and_never_submit_forms(tmp_path: Path) -> None:
    context = replace(tool_context(TARGET, zap_runner(tmp_path), tmp_path), active=True)

    plan = json.dumps(build_plan(context))

    assert '"defaultThreshold": "Off"' in plan
    assert '"postForm": false' in plan
    assert all(f'"id": {rule}' in plan for rule in ACTIVE_RULES)


def test_should_fail_when_zap_fails_or_its_report_is_unreadable(tmp_path: Path) -> None:
    with pytest.raises(ToolError, match="proxy failed"):
        run_zap(tool_context(TARGET, zap_runner(tmp_path, returncode=1), tmp_path))
    with pytest.raises(ToolError, match="could not be read"):
        parse_zap_report("not json")
