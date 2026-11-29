# External tools

bearscan wraps well-known open-source security tools. At every run it looks for each one on `PATH`, runs
the ones it finds, and converts their output into bearscan findings with the same severity scale, CWE, and
OWASP Top 10 2025 labels as the built-in rules. Nothing needs to be configured: install a tool and the next
run uses it. `bearscan setup` installs the missing ones for you, and `bearscan scan --docker` runs all of them
inside the official Kali image without installing anything (see [Docker](docker.md)).

- [Tools for `--path`](#tools-for---path)
- [Tools for `--url`](#tools-for---url)
- [Tool status in the report](#tool-status-in-the-report)
- [Merging duplicates](#merging-duplicates)
- [Network use](#network-use)

Findings from these tools also carry extra OWASP labels where they apply: secrets found by gitleaks and
trufflehog are labeled `API2:2023`, semgrep results get labels derived from their CWE (for example CWE-918 to
`API7:2023`), and every `--url` finding is labeled `API8:2023`. See
[standards coverage](rules.md#standards-coverage).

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

Adds trufflehog's large set of credential detectors over the full history. **Verification is turned off**:
trufflehog would otherwise send each candidate secret to its provider to check whether it is live, and
bearscan keeps secret scanning offline. Same scope rule as gitleaks.

### semgrep: AST-based code analysis

```text
semgrep scan --json --metrics off --disable-version-check --quiet
             --config p/default --config p/owasp-top-ten .
```

Runs from the repository root, so semgrep honors `.gitignore` and `.semgrepignore`. bearscan keeps only
results whose rule category is `security`, and drops semgrep's secret rules because the secret scanners
above mask values before reporting. Severity maps `ERROR` to high, `WARNING` to medium, and `INFO` to low.
OWASP labels from the 2021 list are converted to their 2025 categories (for example `A03:2021` becomes
`A05:2025`). The flagged line and its context are read from your file and masked like built-in findings.

`--config auto` is not used because semgrep refuses it with metrics off. The rulesets are downloaded from
semgrep.dev at each run, so semgrep needs network access.

### osv-scanner: known vulnerabilities in dependencies

```text
osv-scanner scan source --format json --recursive <repo>
```

Finds lockfiles and manifests for npm, PyPI, Go, Cargo, Maven, and other ecosystems, and reports one
finding per advisory group (OWASP A03:2025, Software Supply Chain Failures). Severity comes from the
highest CVSS score (9.0 and up is critical, 7.0 high, 4.0 medium, above 0 low), or from the advisory's own
rating when there is no score. The remediation names the first fixed version and lists the GHSA and CVE
IDs. Dependency findings skip the LLM reviewer.

## Tools for `--url`

These connect only to the URL you pass. Run them only against systems you own or are authorized to test.

### testssl.sh: TLS, certificate, and header checks

```text
testssl --jsonfile <private temp file> --quiet --color 0 --warnings batch <url>
```

Checks offered protocols and ciphers, the certificate chain, expiry and hostname match, known TLS
vulnerabilities (BEAST, LUCKY13, Heartbleed, ROBOT, and others), and HSTS. bearscan keeps rows rated low
to critical and drops per-cipher rows that repeat the summary rows. The overall testssl.sh grade is added
as a note. Header rows map to A02:2025 and TLS rows to A04:2025. Expect one to three minutes per host.
Runs only for `https://` targets. Both the `testssl` and `testssl.sh` binary names are recognized.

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

## Tool status in the report

The summary panel lists every tool with one of four states:

| State | Meaning |
|---|---|
| `name (N)` | Ran and produced N results before merging. |
| `missing` | Not on `PATH`. A note gives the install command for your platform. |
| `skipped` | Does not apply to this target, with the reason (not a git repository root, not HTTPS, already covered by testssl.sh). |
| `failed` | Ran but exited with an error or timed out. A warning shows the tool's message; the rest of the scan continues. |

Timeouts are 15 minutes for gitleaks, trufflehog, and osv-scanner, 30 minutes for semgrep and testssl.sh,
5 minutes for sslscan, and 3 minutes for whatweb.

## Merging duplicates

- **Secrets:** a secret is identified by its file and value, never by the rule that found it. The same
  key reported by the built-in rules, gitleaks, and trufflehog becomes one finding, and the built-in finding
  wins because it has the richest context. A secret that only exists in history stays a separate
  *Secret in git history* finding.
- **Code:** a semgrep result on the same file, line, and CWE as a built-in finding is dropped in favor of
  the built-in one, which carries a remediation written for that exact pattern.
- **Built-in rules:** when a generic rule and a targeted one flag the same line with the same CWE (for
  example `py.dynamic-code` and `llm.output-to-code-execution` on `exec(completion...)`), only the targeted
  finding is kept.

## Network use

| Tool | Network |
|---|---|
| gitleaks | None. |
| trufflehog | None (`--no-verification --no-update`). |
| semgrep | Downloads rulesets from semgrep.dev. Metrics are off and code is never uploaded. |
| osv-scanner | Sends package names and versions (not code) to the osv.dev API. |
| testssl.sh, sslscan, whatweb | Connect only to the `--url` target. |

See the [security model](security-model.md) for the full picture, including the LLM reviewer.
