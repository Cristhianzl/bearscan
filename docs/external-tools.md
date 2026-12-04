# External tools

bearscan wraps well-known open-source security tools. At every run it looks for each one on `PATH`, runs
the ones it finds, and converts their output into bearscan findings with the same severity scale, CWE, and
OWASP Top 10 2025 labels as the built-in rules. Nothing needs to be configured: install a tool and the next
run uses it. `bearscan setup` installs the missing ones for you, and `bearscan scan --docker` runs all of them
inside the official Kali image without installing anything (see [Docker](docker.md)).

- [Tools for `--path`](#tools-for---path)
- [Built-in web checks for `--url`](#built-in-web-checks-for---url)
- [Tools for `--url`](#tools-for---url)
- [Tool status in the report](#tool-status-in-the-report)
- [Merging duplicates](#merging-duplicates)
- [Network use](#network-use)

Findings from these tools also carry extra OWASP labels where they apply: secrets found by gitleaks and
trufflehog are labeled `API2:2023`, semgrep results get labels derived from their CWE (for example CWE-918 to
`API7:2023`), sensitive data in API responses is labeled `API3:2023`, and the other `--url` findings are
labeled `API8:2023`. See [standards coverage](rules.md#standards-coverage).

## Tools for `--path`

### gitleaks: secrets in git history

```text
gitleaks git --report-format json --report-path <private temp file> --exit-code 0
             --no-banner --log-level error <repo>
```

Scans every commit, so it finds secrets in files that were deleted long ago. Each result becomes a
*Secret in git history* finding (high, CWE-798, A07:2025) showing the short commit hash and the masked
match. Runs only when `--path` is the top of a git repository; for a subdirectory or a plain folder it is
skipped, because the built-in rules already cover the current files. A `.gitleaks.toml` in the repository
is honored.

### trufflehog: more secret detectors over git history

```text
trufflehog git file://<repo> --json --no-update --no-verification
```

Adds trufflehog's large set of credential detectors over the full history. **Verification is off by
default**: trufflehog would otherwise send each candidate secret to its provider to check whether it is
live. With `--verify-secrets`, bearscan drops `--no-verification`; a secret the provider confirms becomes a
**critical** *Live secret confirmed by its provider* finding, and unconfirmed candidates stay high. Same
scope rule as gitleaks.

### semgrep: AST-based code analysis

```text
semgrep scan --json --metrics off --disable-version-check --quiet
             --config p/default --config p/owasp-top-ten .
```

Runs from the repository root, so semgrep honors `.gitignore` and `.semgrepignore`. bearscan keeps only
results whose rule category is `security`, and drops semgrep's secret rules because the secret scanners
above mask values before reporting. Severity maps `ERROR` to high, `WARNING` to medium, and `INFO` to low;
**audit rules** (an `audit` segment in the rule ID, or the `audit` subcategory) are hints for a manual look
rather than detections, so they are reported as low. OWASP labels from the 2021 list are converted to their
2025 categories (for example `A03:2021` becomes `A05:2025`). The flagged line and its context are read from
your file and masked like built-in findings.

`--config auto` is not used because semgrep refuses it with metrics off. The rulesets are downloaded from
semgrep.dev at each run, so semgrep needs network access.

### trivy: infrastructure-as-code misconfigurations

```text
trivy fs --scanners misconfig --format json --quiet --timeout 14m
         --skip-dirs '**/node_modules' --skip-dirs '**/.venv' ... --output <private temp file> .
```

Checks Dockerfiles, Kubernetes manifests, Helm charts, Terraform, CloudFormation, and Azure ARM templates
against trivy's built-in checks. bearscan keeps failed checks only, with trivy's own
severity, the check ID (for example `DS-0002` for a container running as root), its resolution, and the
line. Findings are in the `configuration` category and map to A02:2025 (Security Misconfiguration), or
A03:2025 for unpinned base images. Runs from the repository root, skipping the dependency and build folders
bearscan ignores (`node_modules`, `.venv`, `dist`, `build`, and similar), because trivy does not read
`.gitignore` and gigabytes of `node_modules` made it time out.

### osv-scanner: known vulnerabilities in dependencies

```text
osv-scanner scan source --format json --recursive <repo>
```

Finds lockfiles and manifests for npm, PyPI, Go, Cargo, Maven, and other ecosystems, and reports one
finding per advisory group (OWASP A03:2025, Software Supply Chain Failures). Severity comes from the
highest CVSS score (9.0 and up is critical, 7.0 high, 4.0 medium, above 0 low), or from the advisory's own
rating when there is no score. The remediation names the first fixed version and lists the GHSA and CVE
IDs. Dependency findings skip the LLM reviewer.

## Built-in web checks for `--url`

These run first on every `--url` scan and need no external tool. They connect only to the URL you pass. Run
them only against systems you own or are authorized to test.

**Mapping.** With Playwright installed, a headless Chromium opens the target, follows same-origin links up
to 15 pages, and records the documents and the `fetch`/XHR API calls each page makes, which is how it sees
the endpoints of a single-page app. It never clicks buttons, submits forms, or types. Without Playwright,
bearscan reads the HTML links instead and adds a note. A self-signed or otherwise untrusted certificate
does not stop the scan: bearscan retries without verification and says so in the notes.

**Checks.**

| Check | Findings |
|---|---|
| Security headers on the main page | Missing `Content-Security-Policy`, `Strict-Transport-Security` (HTTPS only), `X-Content-Type-Options`, frame protection (`X-Frame-Options` or CSP `frame-ancestors`), and `Referrer-Policy`. |
| Cookies on every response | Missing `Secure` (HTTPS only), `HttpOnly`, or `SameSite`, reported once per cookie. |
| CORS | GET requests with the origin `https://bearscan-cors-probe.invalid` to the main page and up to three API URLs. A reflected origin is medium, or high with `Access-Control-Allow-Credentials: true`; `*` with credentials is also flagged. One finding per site. |
| API data exposure | JSON responses with non-empty sensitive fields (`password`, `password_hash`, `client_secret`, `api_key`, `access_token`, `private_key`, `card_number`, and similar) are high (API3:2023, CWE-213). JSON responses are also matched against the built-in secret rules, and any secret is reported masked. |

## Tools for `--url`

These connect only to the URL you pass. Run them only against systems you own or are authorized to test.

### testssl.sh: TLS and certificate checks

```text
testssl --jsonfile <private temp file> --quiet --color 0 --warnings batch <url>
```

Checks offered protocols and ciphers, the certificate chain, expiry and hostname match, and known TLS
vulnerabilities (BEAST, LUCKY13, Heartbleed, ROBOT, and others). bearscan keeps rows rated low to critical,
drops per-cipher rows that repeat the summary rows, and drops HTTP header rows because the built-in web
checks report headers once for every scan. TLS rows map to A04:2025 (Cryptographic Failures), with
CWE-326 unless testssl.sh names another. The overall testssl.sh grade is added as a note. Expect one to
three minutes per host. Runs only for `https://` targets. Both the `testssl` and `testssl.sh` binary names
are recognized.

### sslscan: fast TLS fallback

```text
sslscan --no-colour --xml=<private temp file> <host>:<port>
```

Runs only when testssl.sh is not installed or failed. Reports SSLv2, SSLv3, TLS 1.0, and TLS 1.1 when
enabled; null, anonymous, and weak cipher suites (grouped into one finding per class); Heartbleed; insecure
renegotiation; TLS compression; and expired, self-signed, not-yet-valid, or short-key certificates.

### whatweb: server version disclosure

```text
whatweb --color=never --no-errors --aggression 1 --log-json=<private temp file> <url>
```

Aggression level 1 sends one request per page plus redirects. bearscan reports version strings exposed by
the `Server` and `X-Powered-By` headers and by detected products (low, CWE-497, A02:2025), once per value.

### nuclei: exposed files and misconfigurations

```text
nuclei -u <url> -jsonl -silent -nc -duc -ni -o <private temp file>
       -severity low,medium,high,critical
       -tags exposure,misconfig,config,cors,cookie,disclosure,headers,ssl,tls
       -etags intrusive,dos,fuzz,bruteforce,brute-force,oast,cve,rce,lfi,rfi,traversal,sqli,xss,ssrf,
              ssti,xxe,injection,deserialization,auth-bypass,default-login
       -tc "regex('^[^A-Z]*((GET|HEAD|OPTIONS)[^A-Z]*)+$', http_method)" -et http/exposures/tokens/
       -rl 20 -timeout 10
```

Runs only read-only templates that look for exposed files and settings, such as `.env`, `.git/config`,
backups, and debug pages. Exploit templates often carry exposure tags too, so every exploit class (CVE
payloads, traversal, injection, default logins) is excluded by name, and interactsh out-of-band callbacks
are off (`-ni`). Only templates whose requests are all GET, HEAD, or OPTIONS run, and the ones that send a
token they find to its provider are left out. Requests are capped at 20 per second. Results on the same URL
are merged into one finding with the most severe template first; request and response bodies are never
stored. If nuclei has no templates yet, bearscan runs `nuclei -update-templates` once and adds a note.

## Tool status in the report

The summary panel lists every tool with one of four states:

| State | Meaning |
|---|---|
| `name (N)` | Ran and produced N results before merging. |
| `missing` | Not on `PATH` (or, for `playwright`, not installed in bearscan's environment). A note gives the install command for your platform. |
| `skipped` | Does not apply to this target, with the reason (not a git repository root, not HTTPS, already covered by testssl.sh). |
| `failed` | Ran but exited with an error or timed out. A warning shows the tool's message; the rest of the scan continues. |

Timeouts are 15 minutes for gitleaks, trufflehog, trivy, osv-scanner, and nuclei, 30 minutes for semgrep
and testssl.sh, 5 minutes for sslscan, and 3 minutes for whatweb.

## Merging duplicates

- **Secrets:** a secret is identified by its file and value, never by the rule that found it. The same
  key reported by the built-in rules, gitleaks, and trufflehog becomes one finding, and the built-in finding
  wins because it has the richest context. A secret that only exists in history stays a separate
  *Secret in git history* finding.
- **Same statement:** findings in the same file with the same CWE within three lines, from different rules
  or tools, are one finding. The most severe one is kept (on a tie, the built-in rule, then the one with
  more OWASP labels), and the others are listed in `related_rules`. Two built-in findings on different
  lines stay separate, and secrets, dependencies, and URL findings are never merged this way.
- **URLs:** nuclei results on the same URL become one finding, and a CORS problem found on several URLs of
  one site is reported once.

## Network use

| Tool | Network |
|---|---|
| gitleaks | None. |
| trufflehog | None by default (`--no-verification --no-update`). With `--verify-secrets`, sends candidate secrets to their providers. |
| semgrep | Downloads rulesets from semgrep.dev. Metrics are off and code is never uploaded. |
| trivy | Downloads its check bundle on first use and when it is outdated. Code is never uploaded. |
| osv-scanner | Sends package names and versions (not code) to the osv.dev API. |
| Built-in web checks | Connect to the `--url` target. Like any visit, its pages may make the browser load third-party scripts, fonts, or analytics; only responses from the target's origin are analyzed. |
| testssl.sh, sslscan, whatweb | Connect only to the `--url` target. |
| nuclei | Connects only to the `--url` target, plus a one-time template download from GitHub when templates are missing. |

See the [security model](security-model.md) for the full picture, including the LLM reviewer.
