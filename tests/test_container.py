import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest
from support import FakeProvider

from bearscan.agents.container import (
    IMAGE_ENV,
    PULL_STAGE,
    ContainerError,
    container_argv,
    default_image,
    scan_in_container,
    stream_docker,
)
from bearscan.agents.orchestrator import review_findings
from bearscan.checks.engine import scan_text
from bearscan.checks.rules import load_rules
from bearscan.core.run import ScanRun
from bearscan.llm.base import LLMResponse, StructuredRequest


def container_run() -> ScanRun:
    findings = tuple(scan_text("eval(data)\n", "app.py", load_rules()))
    now = datetime.now(UTC)
    return ScanRun(
        run_id="20261129T000000Z-abcdef",
        tool_version="0.2.0",
        target="/scan",
        started_at=now,
        finished_at=now,
        files_scanned=1,
        files_skipped=0,
        coverage="complete",
        findings=findings,
        reviewer=None,
        reviewed=0,
        review_cost_usd=None,
        notes=(),
    )


Stage = Callable[[str], None]


class DockerRunner:
    def __init__(self, stdout: str, code: int = 0, image_present: bool = True, pull_code: int = 0) -> None:
        self.stdout, self.returncode = stdout, code
        self.image_present, self.pull_code = image_present, pull_code
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], on_stage: Stage) -> "subprocess.CompletedProcess[str]":
        self.calls.append(argv)
        if argv[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(argv, 0 if self.image_present else 1, "", "")
        if argv[1] == "pull":
            return subprocess.CompletedProcess(argv, self.pull_code, "", "pull access denied")
        on_stage("Running gitleaks")
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, "docker: daemon not running")


def docker_found(_: str) -> str:
    return "/usr/local/bin/docker"


def test_should_mount_repository_read_only_when_scanning_a_path(tmp_path: Path) -> None:
    argv = container_argv("docker", "ghcr.io/cristhianzl/bearscan:0.2.0", tmp_path, None)

    assert argv[:3] == ["docker", "run", "--rm"]
    assert argv[argv.index("--volume") + 1] == f"{tmp_path}:/scan:ro"
    assert argv[-6:] == [
        "ghcr.io/cristhianzl/bearscan:0.2.0",
        "scan",
        "--path",
        "/scan",
        "--no-review",
        "--json",
    ]


def test_should_pass_url_without_mount_when_scanning_a_url() -> None:
    argv = container_argv("docker", "image:tag", None, "https://staging.example.com")

    assert "--volume" not in argv
    assert argv[argv.index("--url") + 1] == "https://staging.example.com"


def test_should_use_versioned_image_unless_overridden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(IMAGE_ENV, raising=False)
    assert default_image().startswith("ghcr.io/cristhianzl/bearscan:")

    monkeypatch.setenv(IMAGE_ENV, "bearscan:local")
    assert default_image() == "bearscan:local"


def test_should_map_target_back_to_host_path_when_container_succeeds(tmp_path: Path) -> None:
    runner = DockerRunner(container_run().model_dump_json())
    stages: list[str] = []

    run = scan_in_container(
        "bearscan:local", tmp_path, on_stage=stages.append, runner=runner, which=docker_found
    )

    assert run.target == str(tmp_path)
    assert run.findings[0].rule_id == "py.dynamic-code"
    assert stages == ["Starting the Kali container", "Running gitleaks"]
    assert not any(call[1] == "pull" for call in runner.calls)
    assert run.notes[-1] == "Tools ran in a local Kali container (image bearscan:local)."


def test_should_raise_with_install_hint_when_docker_is_missing(tmp_path: Path) -> None:
    with pytest.raises(ContainerError, match="Docker was not found"):
        scan_in_container("image", root=tmp_path, runner=DockerRunner(""), which=lambda _: None)


@pytest.mark.parametrize(
    ("stdout", "code", "message"), [("", 125, "container failed with exit code 125"), ("{}", 0, "valid run")]
)
def test_should_raise_when_container_fails_or_returns_garbage(
    tmp_path: Path, stdout: str, code: int, message: str
) -> None:
    with pytest.raises(ContainerError, match=message):
        scan_in_container("image", root=tmp_path, runner=DockerRunner(stdout, code), which=docker_found)


def test_should_pull_image_with_a_stage_message_when_it_is_missing(tmp_path: Path) -> None:
    runner = DockerRunner(container_run().model_dump_json(), image_present=False)
    stages: list[str] = []

    scan_in_container("bearscan:local", tmp_path, on_stage=stages.append, runner=runner, which=docker_found)

    assert ["/usr/local/bin/docker", "pull", "--quiet", "bearscan:local"] in runner.calls
    assert stages[0] == PULL_STAGE


def test_should_raise_with_docker_message_when_pull_fails(tmp_path: Path) -> None:
    runner = DockerRunner("", image_present=False, pull_code=1)

    with pytest.raises(ContainerError, match="pull access denied"):
        scan_in_container("bearscan:local", root=tmp_path, runner=runner, which=docker_found)


def test_should_forward_stage_lines_and_keep_other_stderr_when_streaming() -> None:
    script = (
        "import sys; print('bearscan:stage:Running semgrep', file=sys.stderr); "
        "print('plain warning', file=sys.stderr); print('run-json')"
    )
    stages: list[str] = []

    completed = stream_docker([sys.executable, "-c", script], stages.append)

    assert stages == ["Running semgrep"]
    assert completed.stdout.strip() == "run-json"
    assert completed.stderr == "plain warning\n"


def test_should_review_container_findings_on_the_host_when_provider_is_given() -> None:
    finding_id = container_run().findings[0].id
    review = {
        "finding_id": finding_id,
        "verdict": "true_positive",
        "confidence": 0.9,
        "rationale": "User input reaches eval.",
        "counterevidence": "",
        "fix": "Use ast.literal_eval.",
    }
    provider = FakeProvider(lambda _: LLMResponse(data={"reviews": [review]}))

    class Silent:
        def stage(self, message: str) -> None: ...

        def review_progress(self, done: int, total: int) -> None: ...

        def warning(self, message: str) -> None: ...

    outcome = review_findings(container_run().findings, provider, 60, Silent())

    assert outcome.reviewer == "fake"
    assert outcome.findings[0].review is not None
    assert all(isinstance(request, StructuredRequest) for request in provider.requests)
