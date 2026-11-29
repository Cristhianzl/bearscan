from dataclasses import dataclass
from pathlib import Path

from bearscan.adapters.base import rule_id
from bearscan.adapters.errors import ToolSkippedError
from bearscan.adapters.standards import CREDENTIAL_STANDARDS
from bearscan.core.fingerprint import secret_fingerprint
from bearscan.core.models import Evidence, Finding, Location
from bearscan.core.redaction import clip_text, mask_secret
from bearscan.core.severity import Severity

MAX_SNIPPET_CHARS = 240
COMMIT_PREFIX = 8
REMEDIATION = (
    "Revoke and rotate this credential first. Deleting the line does not remove it from git history: after "
    "rotating, purge it with git filter-repo and ask collaborators to re-clone."
)


@dataclass(frozen=True)
class SecretHit:
    tool: str
    rule: str
    path: str
    line: int
    column: int
    secret: str
    commit: str
    excerpt: str


def build_secret_finding(hit: SecretHit) -> Finding:
    masked = mask_excerpt(hit.excerpt, hit.secret)
    snippet = f"commit {hit.commit[:COMMIT_PREFIX]}: {masked}" if hit.commit else masked
    line = max(hit.line, 1)
    return Finding(
        id=secret_fingerprint(hit.path, hit.secret),
        rule_id=rule_id(hit.tool, hit.rule),
        title=f"Secret in git history: {hit.rule}" if hit.commit else f"Secret: {hit.rule}",
        category="secrets",
        severity=Severity.HIGH,
        cwe="CWE-798",
        owasp="A07:2025",
        location=Location(path=hit.path, line=line, column=max(hit.column, 1)),
        evidence=Evidence(snippet=snippet, context_start=line, context=(snippet,)),
        remediation=REMEDIATION,
        standards=CREDENTIAL_STANDARDS,
    )


def mask_excerpt(excerpt: str, secret: str) -> str:
    if not secret or secret not in excerpt:
        # Why: if the secret cannot be located inside the excerpt, the whole excerpt may contain it.
        return mask_secret(excerpt or secret)
    return clip_text(" ".join(excerpt.replace(secret, mask_secret(secret)).split()), MAX_SNIPPET_CHARS)


def require_git_repository(root: Path) -> None:
    if not (root / ".git").exists():
        raise ToolSkippedError("not the top of a git repository; current files are covered by bearscan rules")
