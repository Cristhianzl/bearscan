from dataclasses import dataclass


@dataclass(frozen=True)
class Recipe:
    tool: str
    brew: str | None = None
    apt: str | None = None
    pipx: str | None = None
    release_binary: bool = False


RECIPES = (
    Recipe("gitleaks", brew="gitleaks", apt="gitleaks"),
    Recipe("trufflehog", brew="trufflehog", apt="trufflehog"),
    Recipe("semgrep", brew="semgrep", pipx="semgrep"),
    Recipe("osv-scanner", brew="osv-scanner", release_binary=True),
    Recipe("trivy", brew="trivy", apt="trivy"),
    Recipe("testssl.sh", brew="testssl", apt="testssl.sh"),
    Recipe("sslscan", brew="sslscan", apt="sslscan"),
    Recipe("whatweb", brew="whatweb", apt="whatweb"),
    Recipe("nuclei", brew="nuclei", apt="nuclei"),
)
