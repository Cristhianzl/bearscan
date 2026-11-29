# bearscan documentation

| Page | What it covers |
|---|---|
| [Installation](installation.md) | Installing bearscan, an LLM reviewer, and the external tools on Linux and macOS. |
| [Kali Linux guide](kali-linux.md) | From a fresh Kali install to a full scan with every tool. |
| [Docker](docker.md) | `bearscan scan --docker` and the official Kali image with every tool installed. |
| [Usage](usage.md) | Commands, options, environment variables, the report, exit codes, and saved runs. |
| [LLM triage](llm-triage.md) | Claude Code, Codex, Ollama, and LiteLLM backends, verdicts, and what reaches the model. |
| [External tools](external-tools.md) | What gitleaks, trufflehog, semgrep, osv-scanner, testssl.sh, sslscan, and whatweb add, and how. |
| [Built-in rules](rules.md) | The 47 rules, their severities, and their CWE, OWASP Top 10 2025, API Security 2023, LLM 2025 and 2026, and Agentic 2026 mappings. |
| [Output format](output-format.md) | The JSON run format and its [schema](schema/scan-run.schema.json). |
| [Security model](security-model.md) | What leaves your machine, how secrets are handled, and how the reviewer is protected. |
| [Architecture](architecture.md) | The pipeline, the modules, and the design decisions behind them. |
| [Troubleshooting](troubleshooting.md) | Common errors and how to fix them. |

Contributing? Start with [CONTRIBUTING.md](../CONTRIBUTING.md).
