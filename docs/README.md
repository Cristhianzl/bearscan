# bearscan documentation

| Page | What it covers |
|---|---|
| [Installation](installation.md) | Installing bearscan, an LLM reviewer, and the external tools on Linux and macOS. |
| [Kali Linux guide](kali-linux.md) | From a fresh Kali install to a full scan with every tool. |
| [Docker](docker.md) | `bearscan scan --docker` and the official Kali image with every tool installed. |
| [Usage](usage.md) | Commands, options, environment variables, the report, cutting noise, the PDF report, updating, exit codes, and saved runs. |
| [CI and the GitHub Action](ci.md) | The GitHub Action, SARIF for code scanning, `--fail-on`, and other CI systems. |
| [Deep analysis](deep-analysis.md) | How the reviewer maps routes and guards and reads the riskiest code, and how every finding is grounded in a real line. |
| [LLM triage](llm-triage.md) | Claude Code, Codex, Ollama, LiteLLM, and local llama.cpp backends, verdicts, and what reaches the model. |
| [Local model](local-model.md) | Run a local GGUF reviewer with llama.cpp — fully offline, no API cost — and the model catalog. |
| [External tools](external-tools.md) | The built-in web checks, and what gitleaks, trufflehog, semgrep, trivy, osv-scanner, testssl.sh, sslscan, whatweb, and nuclei add, and how. |
| [Built-in rules](rules.md) | The 47 rules, file roles and merged findings, their severities, and their CWE, OWASP Top 10 2025, API Security 2023, LLM 2025 and 2026, and Agentic 2026 mappings. |
| [Output format](output-format.md) | The JSON run format, its [schema](schema/scan-run.schema.json), and SARIF. |
| [Security model](security-model.md) | What leaves your machine, how secrets are handled, and how the reviewer is protected. |
| [Architecture](architecture.md) | The pipeline, the modules, and the design decisions behind them. |
| [Troubleshooting](troubleshooting.md) | Common errors and how to fix them. |

Contributing? Start with [CONTRIBUTING.md](../CONTRIBUTING.md).
