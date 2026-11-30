from dataclasses import dataclass


@dataclass(frozen=True)
class Recipe:
    tool: str
    brew: str | None = None
    apt: str | None = None
    pipx: str | None = None
    release_binary: bool = False
    ruby_source: bool = False


RECIPES = (
    Recipe("gitleaks", brew="gitleaks", release_binary=True),
    Recipe("trufflehog", brew="trufflehog", apt="trufflehog", release_binary=True),
    Recipe("semgrep", brew="semgrep", pipx="semgrep"),
    Recipe("osv-scanner", brew="osv-scanner", release_binary=True),
    Recipe("trivy", brew="trivy", apt="trivy", release_binary=True),
    Recipe("testssl.sh", brew="testssl", apt="testssl.sh"),
    Recipe("sslscan", brew="sslscan", apt="sslscan"),
    Recipe("whatweb", apt="whatweb", ruby_source=True),
    Recipe("nuclei", brew="nuclei", apt="nuclei", release_binary=True),
)
