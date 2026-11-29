# Built-in rules

bearscan ships 37 rules in three catalogs: secrets (all files), JavaScript and TypeScript (`.js`, `.jsx`,
`.ts`, `.tsx`, `.mjs`, `.cjs`, plus `.vue`, `.svelte`, and `.html` for raw HTML directives), and Python
(`.py`). Every rule maps to a CWE and an OWASP Top 10 2025 category, and its severity is fixed by the rule:
the LLM reviewer can label a finding but never change its severity.

The catalogs are TOML files in
[`src/bearscan/checks/catalog/`](../src/bearscan/checks/catalog/).

- [Secrets](#secrets)
- [JavaScript and TypeScript](#javascript-and-typescript)
- [Python](#python)
- [How secret rules avoid noise](#how-secret-rules-avoid-noise)
- [OWASP Top 10 2025 coverage](#owasp-top-10-2025-coverage)
- [Rule format](#rule-format)

## Secrets

| Rule ID | Finding | Severity | CWE | OWASP 2025 |
|---|---|---|---|---|
| `secrets.private-key` | Private key committed to the repository | critical | CWE-321 | A04:2025 |
| `secrets.aws-access-key-id` | AWS access key ID | critical | CWE-798 | A07:2025 |
| `secrets.aws-secret-access-key` | AWS secret access key | critical | CWE-798 | A07:2025 |
| `secrets.github-token` | GitHub token | critical | CWE-798 | A07:2025 |
| `secrets.anthropic-api-key` | Anthropic API key | critical | CWE-798 | A07:2025 |
| `secrets.openai-api-key` | OpenAI API key | critical | CWE-798 | A07:2025 |
| `secrets.stripe-live-key` | Stripe live secret or restricted key | critical | CWE-798 | A07:2025 |
| `secrets.supabase-secret-key` | Supabase secret API key | critical | CWE-798 | A07:2025 |
| `secrets.slack-token` | Slack token or webhook URL | high | CWE-798 | A07:2025 |
| `secrets.google-api-key` | Google API key | medium | CWE-798 | A07:2025 |
| `secrets.hardcoded-jwt` | Hardcoded JWT | medium | CWE-798 | A07:2025 |
| `secrets.public-env-secret` | Secret exposed through a public build-time env prefix | high | CWE-200 | A02:2025 |
| `secrets.database-url-credentials` | Database URL with embedded credentials | high | CWE-798 | A07:2025 |
| `secrets.dotenv-assignment` | Hardcoded credential in KEY=value form | high | CWE-798 | A07:2025 |
| `secrets.generic-assignment` | Hardcoded credential | high | CWE-798 | A07:2025 |

## JavaScript and TypeScript

| Rule ID | Finding | Severity | CWE | OWASP 2025 |
|---|---|---|---|---|
| `js.dangerously-set-inner-html` | dangerouslySetInnerHTML without a sanitizer | medium | CWE-79 | A05:2025 |
| `js.raw-html-sink` | Raw HTML sink | medium | CWE-79 | A05:2025 |
| `js.framework-raw-html` | Framework raw HTML directive | medium | CWE-79 | A05:2025 |
| `js.dynamic-code` | Dynamic code execution | high | CWE-95 | A05:2025 |
| `js.command-injection` | Shell command built from a template or concatenation | high | CWE-78 | A05:2025 |
| `js.sql-string-built` | SQL built from interpolated strings | high | CWE-89 | A05:2025 |
| `js.token-in-web-storage` | Credential stored in web storage | medium | CWE-922 | A07:2025 |
| `js.cors-any-origin` | CORS allows any origin | medium | CWE-942 | A02:2025 |
| `js.tls-verification-disabled` | TLS certificate verification disabled | high | CWE-295 | A04:2025 |
| `js.postmessage-any-origin` | postMessage sent to any origin | low | CWE-201 | A01:2025 |
| `js.open-redirect` | Redirect target taken from the request | medium | CWE-601 | A01:2025 |

## Python

| Rule ID | Finding | Severity | CWE | OWASP 2025 |
|---|---|---|---|---|
| `py.subprocess-shell` | subprocess call with shell=True | high | CWE-78 | A05:2025 |
| `py.os-command` | os.system or os.popen with dynamic input | high | CWE-78 | A05:2025 |
| `py.dynamic-code` | eval or exec | high | CWE-95 | A05:2025 |
| `py.unsafe-deserialization` | Unsafe deserialization | high | CWE-502 | A08:2025 |
| `py.sql-string-built` | SQL built from formatted strings | high | CWE-89 | A05:2025 |
| `py.tls-verification-disabled` | TLS certificate verification disabled | high | CWE-295 | A04:2025 |
| `py.debug-enabled` | Debug mode enabled | medium | CWE-489 | A02:2025 |
| `py.jwt-unverified` | JWT accepted without signature verification | high | CWE-347 | A07:2025 |
| `py.weak-hash` | MD5 or SHA-1 hash | low | CWE-327 | A04:2025 |
| `py.cors-any-origin` | CORS allows any origin | medium | CWE-942 | A02:2025 |
| `py.bind-all-interfaces` | Server bound to all network interfaces | low | CWE-1327 | A02:2025 |

## How secret rules avoid noise

- **Masking everywhere.** A secret is masked in the evidence line, in the context lines of every other
  finding, in the JSON, and in what the reviewer sees: the first four characters stay visible when the
  value is 12 characters or longer, followed by `...[redacted:<length>]`.
- **Specific before generic.** Specific detectors run first. The generic rules
  (`secrets.dotenv-assignment` and `secrets.generic-assignment`) skip any span a specific rule already
  matched, so one key is never reported twice.
- **Entropy and placeholders.** Generic and OpenAI rules require a minimum Shannon entropy of 3.5, and
  values such as `example`, `placeholder`, `your-...`, `changeme`, `xxxx`, `${VAR}`, and `{{ var }}` are
  ignored.
- **Supabase JWTs.** A hardcoded JWT whose `role` claim is `service_role` is reported as critical, because
  it bypasses Row Level Security. An `anon` key is public by design and is not reported.
- **Stable IDs.** A finding ID is a hash of the rule, file, and normalized line (or of the file and value
  for secrets), so it stays the same when code above it moves and can be tracked across runs.

## OWASP Top 10 2025 coverage

| Category | Covered by |
|---|---|
| A01 Broken Access Control | `js.open-redirect`, `js.postmessage-any-origin`, semgrep |
| A02 Security Misconfiguration | CORS, debug, bind-all, and public env prefix rules; testssl.sh header rows; whatweb |
| A03 Software Supply Chain Failures | osv-scanner |
| A04 Cryptographic Failures | private keys, disabled TLS verification, weak hashes; testssl.sh and sslscan |
| A05 Injection | XSS, command, code, and SQL injection rules; semgrep |
| A06 Insecure Design | semgrep results without a more specific category |
| A07 Authentication Failures | hardcoded credentials, unverified JWTs, tokens in web storage; gitleaks and trufflehog |
| A08 Software or Data Integrity Failures | `py.unsafe-deserialization`, semgrep |
| A09 Security Logging and Alerting Failures | semgrep, when a ruleset covers it |
| A10 Mishandling of Exceptional Conditions | semgrep, when a ruleset covers it |

## Rule format

Each rule is a `[[rule]]` table:

| Field | Required | Description |
|---|---|---|
| `id` | yes | `<catalog>.<name>`, lowercase, unique across catalogs. |
| `title` | yes | Short finding title shown in the report. |
| `category` | yes | Free-form grouping, such as `secrets`, `injection`, or `xss`. |
| `severity` | yes | `critical`, `high`, `medium`, `low`, or `info`. |
| `cwe` | yes | `CWE-<number>`. |
| `owasp` | yes | OWASP Top 10 2025 category, `A01:2025` to `A10:2025`. |
| `pattern` | yes | Python regular expression, matched line by line. |
| `remediation` | yes | What to do, in one or two sentences. |
| `extensions` | no | File suffixes the rule applies to. Omit to apply to every text file. |
| `unless` | no | Regular expression; a line that also matches it is skipped. |
| `secret` | no | `true` to mask the match (or the `secret` named group) everywhere. |
| `fallback` | no | `true` to skip spans already matched by a specific secret rule. |
| `redact_context` | no | `true` to hide the surrounding lines (used for private keys). |
| `min_entropy` | no | Minimum Shannon entropy of the secret value. |
| `classifier` | no | `jwt` to inspect the token's role claim. |

See [CONTRIBUTING.md](../CONTRIBUTING.md#adding-or-changing-a-built-in-rule) for how to add a rule and its
tests.
