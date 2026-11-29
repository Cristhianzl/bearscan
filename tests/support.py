import base64
import json
import subprocess
from collections.abc import Callable, Mapping
from pathlib import Path

from bearscan.adapters.base import EvidenceFn, ToolContext
from bearscan.adapters.execution import Toolbox
from bearscan.core.run import ToolStatus
from bearscan.llm.base import LLMResponse, StructuredRequest
from bearscan.web.checks import WebReport

AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
PEM_HEADER = "-----BEGIN " + "PRIVATE KEY-----"


def b64url(data: dict[str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode("utf-8")).rstrip(b"=").decode("ascii")


def make_jwt(role: str) -> str:
    header = b64url({"alg": "HS256", "typ": "JWT"})
    payload = b64url({"iss": "supabase", "role": role})
    return f"{header}.{payload}.c2lnbmF0dXJlLXNpZw"


def write_tree(root: Path, files: dict[str, str]) -> Path:
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


class FakeProvider:
    def __init__(self, answer: Callable[[StructuredRequest], LLMResponse], name: str = "fake") -> None:
        self.requests: list[StructuredRequest] = []
        self._answer = answer
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    def complete_json(self, request: StructuredRequest) -> LLMResponse:
        self.requests.append(request)
        return self._answer(request)


def completed(stdout: str = "", returncode: int = 0, stderr: str = "") -> "subprocess.CompletedProcess[str]":
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class ScriptedRunner:
    def __init__(self, respond: Callable[[list[str]], "subprocess.CompletedProcess[str]"]) -> None:
        self.calls: list[tuple[list[str], Path]] = []
        self._respond = respond

    def __call__(
        self, argv: list[str], stdin_text: str, cwd: Path, env: Mapping[str, str], timeout_s: float
    ) -> "subprocess.CompletedProcess[str]":
        self.calls.append((argv, cwd))
        return self._respond(argv)


def tool_context(
    target: str, runner: ScriptedRunner, workdir: Path, evidence: EvidenceFn | None = None
) -> ToolContext:
    workdir.mkdir(parents=True, exist_ok=True)
    return ToolContext(target, "/usr/bin/tool", workdir, runner, 60.0, evidence)


NO_TOOLS = Toolbox(which=lambda _: None)

OSV_REPORT = json.dumps(
    {
        "results": [
            {
                "source": {"path": "/repo/package-lock.json", "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
                        "groups": [
                            {
                                "ids": ["GHSA-35jh-r3h4-6jhm"],
                                "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"],
                                "max_severity": "7.2",
                            },
                            {
                                "ids": ["GHSA-29mw-wpgm-hmr9"],
                                "aliases": ["CVE-2020-28500"],
                                "max_severity": "",
                            },
                        ],
                        "vulnerabilities": [
                            {
                                "id": "GHSA-35jh-r3h4-6jhm",
                                "summary": "Command Injection in lodash",
                                "database_specific": {"cwe_ids": ["CWE-77", "CWE-94"], "severity": "HIGH"},
                                "affected": [
                                    {
                                        "package": {"name": "lodash-es", "ecosystem": "npm"},
                                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.20"}]}],
                                    },
                                    {
                                        "package": {"name": "lodash", "ecosystem": "npm"},
                                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                                    },
                                ],
                            },
                            {
                                "id": "GHSA-29mw-wpgm-hmr9",
                                "summary": "ReDoS in lodash",
                                "database_specific": {"severity": "MODERATE", "github_reviewed": True},
                            },
                        ],
                    }
                ],
            }
        ]
    }
)


def no_web_checks(target: str, stage: Callable[[str], None]) -> WebReport:
    status = ToolStatus(name="playwright", state="missing", detail="not installed")
    return WebReport((), (f"Could not load {target}; the built-in web checks did not run.",), status)
