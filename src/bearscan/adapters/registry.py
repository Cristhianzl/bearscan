from bearscan.adapters import gitleaks, nuclei, osv, semgrep, sslscan, testssl, trivy, trufflehog, whatweb
from bearscan.adapters.base import Adapter

CODE_ADAPTERS = (
    Adapter(gitleaks.SPEC, gitleaks.run_gitleaks),
    Adapter(trufflehog.SPEC, trufflehog.run_trufflehog),
    Adapter(semgrep.SPEC, semgrep.run_semgrep),
    Adapter(trivy.SPEC, trivy.run_trivy),
    Adapter(osv.SPEC, osv.run_osv_scanner),
)
# Why: testssl.sh runs first so sslscan, a faster subset of it, only runs when testssl.sh is missing or fails.
URL_ADAPTERS = (
    Adapter(testssl.SPEC, testssl.run_testssl),
    Adapter(sslscan.SPEC, sslscan.run_sslscan),
    Adapter(whatweb.SPEC, whatweb.run_whatweb),
    Adapter(nuclei.SPEC, nuclei.run_nuclei),
)
