import re
from collections.abc import Iterator

from pydantic import Field, TypeAdapter

from bearscan.adapters.base import (
    ToolContext,
    ToolModel,
    ToolOutcome,
    ToolSpec,
    parse_json,
    read_report,
    require_exit,
)
from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.core.models import Finding
from bearscan.core.severity import Severity

SPEC = ToolSpec(
    name="whatweb",
    binaries=("whatweb",),
    linux_install="sudo apt install whatweb",
    macos_install="brew install whatweb",
    timeout_s=180.0,
)
REPORT_NAME = "whatweb.json"
HEADER_PLUGINS = ("HTTPServer", "X-Powered-By")
HAS_DIGIT = re.compile(r"\d")
DISCLOSURE_FIX = (
    "Hide product versions: drop the X-Powered-By header and trim the Server header at the proxy or app."
)


class WhatwebPlugin(ToolModel):
    string: list[str] = Field(default_factory=list)
    version: list[str] = Field(default_factory=list)


class WhatwebTarget(ToolModel):
    target: str = ""
    plugins: dict[str, WhatwebPlugin] = Field(default_factory=dict)


REPORT = TypeAdapter(list[WhatwebTarget])


def run_whatweb(context: ToolContext) -> ToolOutcome:
    report = context.workdir / REPORT_NAME
    # Why: aggression level 1 sends one request per page (plus redirects), which keeps the check passive.
    completed = context.invoke(
        ["--color=never", "--no-errors", "--aggression", "1", f"--log-json={report}", context.target]
    )
    require_exit(completed, SPEC.name)
    return ToolOutcome(parse_whatweb_report(read_report(report, SPEC.name), context.target))


def parse_whatweb_report(text: str, target: str) -> tuple[Finding, ...]:
    entries = parse_json(REPORT, text.strip() or "[]", SPEC.name)
    return tuple(build_url_finding(target, issue) for entry in entries for issue in _disclosures(entry))


def _disclosures(entry: WhatwebTarget) -> Iterator[UrlIssue]:
    headers = {name: entry.plugins[name].string for name in HEADER_PLUGINS if name in entry.plugins}
    header_text = " ".join(value for values in headers.values() for value in values)
    for name, values in headers.items():
        for value in values:
            if name == "X-Powered-By" or HAS_DIGIT.search(value):
                yield _disclosure(f"header-{name}", f"{name} header discloses {value}", value)
    for name, plugin in entry.plugins.items():
        for version in plugin.version:
            if name not in HEADER_PLUGINS and version not in header_text:
                yield _disclosure(f"version-{name}", f"{name} {version} is disclosed", f"{name} {version}")


def _disclosure(check: str, title: str, detail: str) -> UrlIssue:
    return UrlIssue(
        tool=SPEC.name,
        check=check,
        title=title,
        severity=Severity.LOW,
        detail=detail,
        remediation=DISCLOSURE_FIX,
        cwe="CWE-497",
        owasp="A02:2025",
    )
