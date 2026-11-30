# Built-in rules

bearscan ships 47 rules in four catalogs: secrets (all files), JavaScript and TypeScript (`.js`, `.jsx`,
`.ts`, `.tsx`, `.mjs`, `.cjs`, plus `.vue`, `.svelte`, and `.html` for raw HTML directives), Python (`.py`),
and LLM and AI agent applications (Python and JavaScript). Every rule maps to a CWE and an OWASP Top 10 2025
category, and, where the relation is real, to the OWASP API Security Top 10 2023, the OWASP Top 10 for LLM
Applications (2025 and 2026 editions), and the OWASP Top 10 for Agentic Applications 2026. Severity is fixed
by the rule: the LLM reviewer can label a finding but never change its severity.

The catalogs are TOML files in
[`src/bearscan/checks/catalog/`](../src/bearscan/checks/catalog/).

- [Secrets](#secrets)
- [JavaScript and TypeScript](#javascript-and-typescript)
- [Python](#python)
- [LLM and AI agent applications](#llm-and-ai-agent-applications)
- [How secret rules avoid noise](#how-secret-rules-avoid-noise)
- [How code rules avoid noise](#how-code-rules-avoid-noise)
- [Standards coverage](#standards-coverage)
- [Rule format](#rule-format)

## Secrets

| Rule ID | Finding | Severity | CWE | OWASP 2025 | Also maps to |
|---|---|---|---|---|---|
| `secrets.private-key` | Private key committed to the repository | critical | CWE-321 | A04:2025 | - |
| `secrets.aws-access-key-id` | AWS access key ID | critical | CWE-798 | A07:2025 | API2:2023 |
| `secrets.aws-secret-access-key` | AWS secret access key | critical | CWE-798 | A07:2025 | API2:2023 |
| `secrets.github-token` | GitHub token | critical | CWE-798 | A07:2025 | API2:2023 |
| `secrets.anthropic-api-key` | Anthropic API key | critical | CWE-798 | A07:2025 | API2:2023, LLM10:2025, LLM06:2026 |
| `secrets.openai-api-key` | OpenAI API key | critical | CWE-798 | A07:2025 | API2:2023, LLM10:2025, LLM06:2026 |
| `secrets.stripe-live-key` | Stripe live secret or restricted key | critical | CWE-798 | A07:2025 | API2:2023 |
| `secrets.supabase-secret-key` | Supabase secret API key | critical | CWE-798 | A07:2025 | API2:2023 |
| `secrets.slack-token` | Slack token or webhook URL | high | CWE-798 | A07:2025 | API2:2023 |
| `secrets.google-api-key` | Google API key | medium | CWE-798 | A07:2025 | API2:2023 |
| `secrets.hardcoded-jwt` | Hardcoded JWT | medium | CWE-798 | A07:2025 | API2:2023 |
| `secrets.public-env-secret` | Secret exposed through a public build-time env prefix | high | CWE-200 | A02:2025 | API2:2023 |
| `secrets.database-url-credentials` | Database URL with embedded credentials | high | CWE-798 | A07:2025 | API2:2023 |
| `secrets.dotenv-assignment` | Hardcoded credential in KEY=value form | high | CWE-798 | A07:2025 | API2:2023 |
| `secrets.generic-assignment` | Hardcoded credential | high | CWE-798 | A07:2025 | API2:2023 |

## JavaScript and TypeScript

| Rule ID | Finding | Severity | CWE | OWASP 2025 | Also maps to |
|---|---|---|---|---|---|
| `js.dangerously-set-inner-html` | dangerouslySetInnerHTML without a sanitizer | medium | CWE-79 | A05:2025 | - |
| `js.raw-html-sink` | Raw HTML sink | medium | CWE-79 | A05:2025 | - |
| `js.framework-raw-html` | Framework raw HTML directive | medium | CWE-79 | A05:2025 | - |
| `js.dynamic-code` | Dynamic code execution | high | CWE-95 | A05:2025 | - |
| `js.command-injection` | Shell command built from a template or concatenation | high | CWE-78 | A05:2025 | - |
| `js.sql-string-built` | SQL built from interpolated strings | high | CWE-89 | A05:2025 | - |
| `js.token-in-web-storage` | Credential stored in web storage | medium | CWE-922 | A07:2025 | API2:2023 |
| `js.cors-any-origin` | CORS allows any origin | medium | CWE-942 | A02:2025 | API8:2023 |
| `js.tls-verification-disabled` | TLS certificate verification disabled | high | CWE-295 | A04:2025 | API10:2023 |
| `js.postmessage-any-origin` | postMessage sent to any origin | low | CWE-201 | A01:2025 | - |
| `js.open-redirect` | Redirect target taken from the request | medium | CWE-601 | A01:2025 | - |

## Python

| Rule ID | Finding | Severity | CWE | OWASP 2025 | Also maps to |
|---|---|---|---|---|---|
| `py.subprocess-shell` | subprocess call with shell=True | high | CWE-78 | A05:2025 | - |
| `py.os-command` | os.system or os.popen with dynamic input | high | CWE-78 | A05:2025 | - |
| `py.dynamic-code` | eval or exec | high | CWE-95 | A05:2025 | - |
| `py.unsafe-deserialization` | Unsafe deserialization | high | CWE-502 | A08:2025 | - |
| `py.sql-string-built` | SQL built from formatted strings | high | CWE-89 | A05:2025 | - |
| `py.tls-verification-disabled` | TLS certificate verification disabled | high | CWE-295 | A04:2025 | API10:2023 |
| `py.debug-enabled` | Debug mode enabled | medium | CWE-489 | A02:2025 | API8:2023 |
| `py.jwt-unverified` | JWT accepted without signature verification | high | CWE-347 | A07:2025 | API2:2023 |
| `py.weak-hash` | MD5 or SHA-1 hash | low | CWE-327 | A04:2025 | - |
| `py.cors-any-origin` | CORS allows any origin | medium | CWE-942 | A02:2025 | API8:2023 |
| `py.bind-all-interfaces` | Server bound to all network interfaces | low | CWE-1327 | A02:2025 | API8:2023 |

## LLM and AI agent applications

| Rule ID | Finding | Severity | CWE | OWASP 2025 | Also maps to |
|---|---|---|---|---|---|
| `llm.output-to-code-execution` | Model output executed as code | high | CWE-95 | A05:2025 | LLM05:2025, LLM10:2026, ASI05:2026 |
| `llm.output-to-html` | Model output rendered as raw HTML | medium | CWE-79 | A05:2025 | LLM05:2025, LLM10:2026 |
| `llm.agent-shell-tool` | Agent given a shell or code interpreter tool | high | CWE-250 | A06:2025 | LLM06:2025, LLM03:2026, ASI02:2026, ASI05:2026 |
| `llm.dangerous-code-flag` | LLM framework allowed to run dangerous code or requests | high | CWE-94 | A06:2025 | LLM06:2025, LLM03:2026, ASI05:2026 |
| `llm.dangerous-deserialization-flag` | Vector store loaded with unsafe deserialization | high | CWE-502 | A08:2025 | LLM08:2025, LLM09:2026, ASI06:2026 |
| `llm.trust-remote-code` | Model loaded with trust_remote_code=True | high | CWE-494 | A08:2025 | LLM03:2025, LLM04:2026, ASI04:2026 |
| `llm.unsafe-model-load` | Model weights loaded with pickle | medium | CWE-502 | A08:2025 | LLM03:2025, LLM04:2025, LLM04:2026, LLM05:2026, ASI04:2026 |
| `llm.browser-exposed-key` | LLM SDK allowed to run in the browser | high | CWE-522 | A07:2025 | LLM02:2025, LLM02:2026, LLM10:2025, LLM06:2026 |
| `llm.public-env-llm-key` | LLM provider key exposed through a public build-time env prefix | high | CWE-200 | A02:2025 | LLM02:2025, LLM02:2026, LLM10:2025, LLM06:2026 |
| `llm.user-input-in-system-prompt` | User input interpolated into a system prompt | medium | CWE-1427 | A05:2025 | LLM01:2025, LLM01:2026, ASI01:2026 |

## How secret rules avoid noise

- **Masking everywhere.** A secret is masked in the evidence line, in the context lines of every other
  finding, in the JSON, and in what the reviewer sees: the first four characters stay visible when the
  value is 12 characters or longer, followed by `...[redacted:<length>]`.
- **Specific before generic.** Specific detectors run first. The generic rules
  (`secrets.dotenv-assignment` and `secrets.generic-assignment`) skip any span a specific rule already
  matched, so one key is never reported twice.
- **Entropy and placeholders.** Generic and OpenAI rules require a minimum Shannon entropy of 3.5, and
  values such as `example`, `placeholder`, `your-...`, `changeme`, `xxxx`, `${VAR}`, `$VAR`, `%VAR%`, and
  `{{ var }}` are ignored.
- **Placeholder keys.** A private key block that opens and closes on one line with at most 40 characters
  between the markers, such as `"-----BEGIN PRIVATE KEY-----\nMIGT...\n-----END PRIVATE KEY-----"` in docs or
  a test fixture, is not reported: the shortest real key body (Ed25519) is 64 characters.
- **Comments and strings still count for secrets.** A key pasted into a comment or a docstring is still a
  leak, so secret rules match everywhere; only code rules skip comments and strings (see below).
- **Supabase JWTs.** A hardcoded JWT whose `role` claim is `service_role` is reported as critical, because
  it bypasses Row Level Security. An `anon` key is public by design and is not reported.
- **Stable IDs.** A finding ID is a hash of the rule, file, and normalized line (or of the file and value
  for secrets), so it stays the same when code above it moves and can be tracked across runs.
- **Local database URLs.** `secrets.database-url-credentials` ignores URLs whose host is `localhost`,
  `127.0.0.1`, `0.0.0.0`, `[::1]`, or `host.docker.internal`: they are development defaults, not leaks.

## How code rules avoid noise

Rules that look for a dangerous call or setting (`eval(`, `shell=True`, `.execute(f"...`,
`dangerouslySetInnerHTML`, `verify=False`, and the like) skip a match that starts inside a comment or, in
Python, inside a string literal or docstring. A docstring example such as
`await db.execute(text(f"SELECT ... {table}"))`, a log message that mentions `shell=True`, or a comment that
says the code never uses `dangerouslySetInnerHTML` is not reported. Python files are read with Python's own
tokenizer; when a file cannot be tokenized, every match is kept. In JavaScript and TypeScript only comments
are skipped, because JSX text makes string boundaries unreliable. Rules that must see inside strings, such
as `py.jwt-unverified` (`"verify_signature": False`) and every secret rule, are not affected.

## File roles and merged findings

After every rule and tool has run, bearscan refines the findings before anything is reviewed.

**File roles.** Each finding gets a role from its path, checked in this order:

| Role | Paths (examples) |
|---|---|
| `fixture` | `fixtures/`, `__fixtures__/`, `testdata/`, `__mocks__/`, `mocks/` |
| `test` | `tests/`, `__tests__/`, `spec/`, `e2e/`, `cypress/`, `playwright/`, `test_*.py`, `*_test.go`, `*.test.ts`, `*.spec.js`, `conftest.py` |
| `migration` | `migrations/`, `alembic/`, `migrate/` |
| `example` | `examples/`, `samples/`, `demos/`, `*.example`, `*.sample`, `*.template` |
| `docs` | `docs/`, `doc/`, `*.md`, `*.mdx`, `*.rst`, `*.adoc`, `*.txt` |
| `code` | everything else |

A finding outside `code` drops one severity level (critical to high, high to medium, and so on), so the
report and the reviewer start with production code. Secrets and vulnerable dependencies keep their
severity in any file, because a leaked key in a test is still a leaked key.

**One finding per statement.** Findings in the same file with the same CWE within three lines, from
different rules or tools, are merged. The kept finding is the most severe one; on a tie, a built-in rule
wins over a tool, then the finding with more OWASP labels. The others are listed in `related_rules`. Two
built-in findings on different lines are never merged, and secrets, dependencies, URL findings, and
findings without a CWE are left alone.

**Ignore file.** Finally, `.bearscanignore` marks accepted findings as suppressed; see
[Cutting noise](usage.md#cutting-noise).

## Standards coverage

Each finding carries its OWASP Top 10 2025 category in `owasp` and any other matching labels in `standards`.
Findings from external tools get their extra labels from the CWE they report (for example, a semgrep result
with CWE-918 is labeled `API7:2023`), and every `--url` finding is labeled `API8:2023`, Security
Misconfiguration. Categories that depend on runtime behavior or business logic are listed as not covered:
static analysis cannot see them, and claiming otherwise would overstate the coverage.

### OWASP Top 10 2025

| Category | Covered by |
|---|---|
| A01 Broken Access Control | `js.open-redirect`, `js.postmessage-any-origin`, semgrep |
| A02 Security Misconfiguration | CORS, debug, bind-all, and public env prefix rules (including `llm.public-env-llm-key`); testssl.sh header rows; whatweb |
| A03 Software Supply Chain Failures | osv-scanner |
| A04 Cryptographic Failures | private keys, disabled TLS verification, weak hashes; testssl.sh and sslscan |
| A05 Injection | XSS, command, code, and SQL injection rules; `llm.output-to-code-execution`, `llm.output-to-html`, `llm.user-input-in-system-prompt`; semgrep |
| A06 Insecure Design | `llm.agent-shell-tool`, `llm.dangerous-code-flag`; semgrep results without a more specific category |
| A07 Authentication Failures | hardcoded credentials, unverified JWTs, tokens in web storage, `llm.browser-exposed-key`; gitleaks and trufflehog |
| A08 Software or Data Integrity Failures | `py.unsafe-deserialization`, `llm.trust-remote-code`, `llm.unsafe-model-load`, `llm.dangerous-deserialization-flag`; semgrep |
| A09 Security Logging and Alerting Failures | semgrep, when a ruleset covers it |
| A10 Mishandling of Exceptional Conditions | semgrep, when a ruleset covers it |

### OWASP API Security Top 10 2023

| Category | Covered by |
|---|---|
| API1:2023 Broken Object Level Authorization | semgrep results with CWE-639 |
| API2:2023 Broken Authentication | hardcoded credential rules, `js.token-in-web-storage`, `py.jwt-unverified`; gitleaks and trufflehog |
| API3:2023 Broken Object Property Level Authorization | not covered (needs the API schema and runtime context) |
| API4:2023 Unrestricted Resource Consumption | semgrep results with CWE-400, CWE-770, or CWE-1333 |
| API5:2023 Broken Function Level Authorization | not covered (needs runtime authorization context) |
| API6:2023 Unrestricted Access to Sensitive Business Flows | not covered (business logic) |
| API7:2023 Server Side Request Forgery | semgrep results with CWE-918 |
| API8:2023 Security Misconfiguration | CORS, debug, and bind-all rules; testssl.sh, sslscan, and whatweb; semgrep results with CWE-319 or CWE-942 |
| API9:2023 Improper Inventory Management | not covered |
| API10:2023 Unsafe Consumption of APIs | `js.tls-verification-disabled`, `py.tls-verification-disabled`; semgrep results with CWE-295 |

### OWASP Top 10 for LLM Applications (2025 and 2026)

The 2026 edition reordered the categories and renamed one, so LLM findings carry both IDs.

| 2025 | 2026 | Category | Covered by |
|---|---|---|---|
| LLM01:2025 | LLM01:2026 | Prompt Injection | `llm.user-input-in-system-prompt`; semgrep results with CWE-1427 |
| LLM02:2025 | LLM02:2026 | Sensitive Information Disclosure | `llm.browser-exposed-key`, `llm.public-env-llm-key` |
| LLM03:2025 | LLM04:2026 | Supply Chain | `llm.trust-remote-code`, `llm.unsafe-model-load` |
| LLM04:2025 | LLM05:2026 | Data and Model Poisoning | `llm.unsafe-model-load` |
| LLM05:2025 | LLM10:2026 | Improper Output Handling | `llm.output-to-code-execution`, `llm.output-to-html` |
| LLM06:2025 | LLM03:2026 | Excessive Agency | `llm.agent-shell-tool`, `llm.dangerous-code-flag` |
| LLM07:2025 | | System Prompt Leakage | not covered |
| | LLM08:2026 | Hidden Context Exposure | not covered |
| LLM08:2025 | LLM09:2026 | Vector and Embedding Weaknesses | `llm.dangerous-deserialization-flag` |
| LLM09:2025 | LLM07:2026 | Misinformation | not covered (model behavior) |
| LLM10:2025 | LLM06:2026 | Unbounded Consumption | leaked Anthropic and OpenAI keys, `llm.browser-exposed-key`, `llm.public-env-llm-key` |

### OWASP Top 10 for Agentic Applications 2026

| Category | Covered by |
|---|---|
| ASI01:2026 Agent Goal Hijack | `llm.user-input-in-system-prompt`; semgrep results with CWE-1427 |
| ASI02:2026 Tool Misuse and Exploitation | `llm.agent-shell-tool` |
| ASI03:2026 Identity and Privilege Abuse | not covered |
| ASI04:2026 Agentic Supply Chain Vulnerabilities | `llm.trust-remote-code`, `llm.unsafe-model-load` |
| ASI05:2026 Unexpected Code Execution (RCE) | `llm.output-to-code-execution`, `llm.agent-shell-tool`, `llm.dangerous-code-flag` |
| ASI06:2026 Memory & Context Poisoning | `llm.dangerous-deserialization-flag` |
| ASI07:2026 Insecure Inter-Agent Communication | not covered |
| ASI08:2026 Cascading Failures | not covered (runtime behavior) |
| ASI09:2026 Human-Agent Trust Exploitation | not covered (runtime behavior) |
| ASI10:2026 Rogue Agents | not covered (runtime behavior) |

The agentic list numbers its entries ASI01 to ASI10; bearscan adds `:2026` so every label names its edition.

Sources: [OWASP Top 10 2025](https://owasp.org/Top10/2025/),
[OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/),
[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) and
[2026](https://genai.owasp.org/top-10-for-llm-applications-2026/),
[OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/).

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
| `code_only` | no | `true` to skip a match that starts inside a comment, or a Python string or docstring. Set it only when the match always starts at code syntax. |
| `fallback` | no | `true` to skip spans already matched by a specific secret rule. |
| `redact_context` | no | `true` to hide the surrounding lines (used for private keys). |
| `min_entropy` | no | Minimum Shannon entropy of the secret value. |
| `classifier` | no | `jwt` to inspect the token's role claim. |
| `standards` | no | Extra labels: `API1:2023` to `API10:2023`, `LLM01:2025` to `LLM10:2025`, `LLM01:2026` to `LLM10:2026`, or `ASI01:2026` to `ASI10:2026`. Unknown labels are rejected when the catalog loads. |

See [CONTRIBUTING.md](../CONTRIBUTING.md#adding-or-changing-a-built-in-rule) for how to add a rule and its
tests.
