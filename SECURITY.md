# Security Policy

bearscan handles secrets, scans untrusted repositories, and talks to LLMs, so we treat weaknesses in
bearscan itself as high priority.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

Until 1.0, only the latest minor release receives security fixes.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately through GitHub:

1. Open <https://github.com/cristhianzl/bearscan/security/advisories/new>.
2. Describe the issue, the affected version (`bearscan --version`), your platform, and the steps to
   reproduce it. A minimal repository or command that triggers it helps the most.

Only the maintainers can see the report. You can expect an acknowledgement within a week and a status
update at least every two weeks until the issue is resolved. Once a fix ships, we publish a GitHub
Security Advisory and credit you, unless you prefer to stay anonymous.

## In scope

Weaknesses in bearscan's own code and behavior, for example:

- A secret value reaching the terminal, the saved run file, a tool argument, or the LLM unmasked.
- Repository content that escapes the untrusted-data boundary and steers the LLM reviewer.
- Command injection or path traversal through repository content, tool output, or CLI options.
- bearscan sending data anywhere not described in the [security model](docs/security-model.md).
- Run files or temporary files readable by other local users.

## Out of scope

- Findings that bearscan reports in a project you scanned. Report those to that project.
- Vulnerabilities in the external tools bearscan runs (gitleaks, trufflehog, semgrep, osv-scanner,
  testssl.sh, sslscan, whatweb) or in Claude Code, Ollama, or LiteLLM. Report those upstream.
- False positives and false negatives. Open a regular issue with the
  [rule report form](https://github.com/cristhianzl/bearscan/issues/new?template=rule_report.yml).

## Responsible use

bearscan is built for defensive work on code and environments you own or are authorized to test. Do not
point `--url` at systems without permission.
