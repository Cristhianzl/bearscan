from datetime import datetime
from typing import Literal

from bearscan.core.models import Finding, FrozenModel


class ToolStatus(FrozenModel):
    name: str
    state: Literal["ran", "missing", "failed", "skipped"]
    findings: int = 0
    detail: str = ""


class ScanRun(FrozenModel):
    run_id: str
    tool_version: str
    target: str
    started_at: datetime
    finished_at: datetime
    files_scanned: int
    files_skipped: int
    coverage: Literal["complete", "partial"]
    findings: tuple[Finding, ...]
    reviewer: str | None
    reviewed: int
    review_cost_usd: float | None
    notes: tuple[str, ...]
    kind: Literal["path", "url"] = "path"
    tools: tuple[ToolStatus, ...] = ()
    review_error: str | None = None
