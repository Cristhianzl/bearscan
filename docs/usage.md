# Usage

```text
bearscan scan [--path DIR | --url URL] [OPTIONS]
bearscan setup [--dry-run] [--yes]
```

`bearscan setup` installs the external tools that are missing on your machine; see
[Installation](installation.md#let-bearscan-install-them). The rest of this page covers `bearscan scan`.

Choose one target:

- `--path DIR` audits a local repository. Built-in rules always run; gitleaks, trufflehog, semgrep, and
  osv-scanner run when installed; the LLM reviewer triages the results. Without `--path` or `--url`,
  bearscan audits the current directory, so `bearscan scan` from inside a repository is enough.
- `--url URL` checks a dev or staging URL **you own or are authorized to test**, using testssl.sh, sslscan,
  and whatweb when installed.

## Examples

```bash
# Full audit of the repository you are in, triaged by Claude Code
cd my-repo
bearscan scan

# Same, for a repository somewhere else
bearscan scan --path ./my-repo

# Deterministic checks only: no LLM involved
bearscan scan --path ./my-repo --no-review

# Triage with Codex, a local Ollama model, or a LiteLLM proxy
bearscan scan --path ./my-repo --llm codex
bearscan scan --path ./my-repo --llm ollama --model qwen2.5-coder:14b
bearscan scan --path ./my-repo --llm litellm --model ollama/llama3.1 --llm-base-url http://localhost:4000/v1

# Machine-readable output (the report goes to stderr, JSON to stdout)
bearscan scan --path ./my-repo --json > run.json

# TLS, certificate, and server checks for a staging environment
bearscan scan --url https://staging.example.com

# Run every tool inside the official Kali image; the review still runs on your machine
bearscan scan --docker
```

## Options

| Option | Default | Description |
|---|---|---|
| `--path DIR` | current directory | Local repository to audit. Must be an existing directory. |
| `--url URL` | | `http://` or `https://` URL to check instead of a repository. Embedded credentials (`user:pass@`) are refused. |
| `--review / --no-review` | `--review` | Let an LLM triage the findings. Applies to `--path` only. |
| `--llm NAME` | `claude-code` | Reviewer backend: `claude-code`, `codex`, `ollama`, or `litellm`. |
| `--model NAME` | backend default | Model passed to the backend. Required for `litellm`. |
| `--llm-base-url URL` | backend default | Endpoint for `ollama` (`http://localhost:11434`) or `litellm` (`http://localhost:4000/v1`). |
| `--max-review N` | `60` | Most findings sent to the reviewer, from 1 to 500. The rest stay unreviewed. |
| `--json` | off | Print the run as JSON on stdout instead of the terminal report. |
| `--docker` | off | Run the tools inside the bearscan Kali image (see [Docker](docker.md)). The LLM review still runs on your machine. |
| `--version` | | Print the version and exit. |
| `--help` | | Show help for a command. |

### Environment variables

| Variable | Same as |
|---|---|
| `BEARSCAN_LLM_PROVIDER` | `--llm` |
| `BEARSCAN_LLM_MODEL` | `--model` |
| `BEARSCAN_LLM_BASE_URL` | `--llm-base-url` |
| `BEARSCAN_LLM_API_KEY` | Bearer key for `litellm`. It has no flag on purpose, so it never lands in shell history. |
| `BEARSCAN_DOCKER_IMAGE` | Image used by `--docker` instead of `ghcr.io/cristhianzl/bearscan:<version>`. |

Command-line options take precedence over environment variables.

## Reading the report

While a scan runs, a small walking bear shows what bearscan is doing: a description that changes every few
seconds, and below it, in grey, the real current stage (such as `Running semgrep`) and the elapsed time. It
disappears when the report prints, and it is not shown when the output is not a terminal.

The terminal report has four parts:

1. **Summary panel:** the target, how many files were scanned or skipped, review status and cost, which
   external tools ran (with their finding counts), and a count per severity.
2. **Findings table:** every actionable finding, sorted by severity, with its location and review verdict.
   Findings the reviewer marked as *false positive* are hidden here but kept in the JSON.
3. **Detail panels** for up to ten critical and high findings: the masked evidence line, the reviewer's
   rationale, the fix, and the CWE and OWASP 2025 category.
4. **Notes:** files skipped by `.gitignore`, tool notes (such as the testssl.sh grade), and one line per
   external tool that did not run, with the reason or the install command.

Review verdicts read as follows:

| Verdict | Meaning |
|---|---|
| likely real (NN%) | The reviewer thinks an attacker could plausibly use it. |
| uncertain (NN%) | The evidence shown is not enough to decide. Look at it yourself. |
| false positive | Test fixture, example, public-by-design value, sanitized input, or dead code. Hidden from the table. |
| not reviewed | Review was off, skipped, beyond `--max-review`, or the finding is a dependency or URL finding. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan finished. Findings do not change the exit code yet. |
| `1` | Unexpected error, the `--docker` container failed, or `bearscan setup` could not install a tool. |
| `2` | Invalid usage: both `--path` and `--url`, an invalid `--url`, a missing `--path`, or `litellm` without `--model`. |

A `--fail-on <severity>` option for CI pipelines is on the [roadmap](../README.md#roadmap).

## Saved runs

Every run is saved as JSON, whatever the output mode:

| Platform | Directory |
|---|---|
| Linux | `~/.local/share/bearscan/runs/` |
| macOS | `~/Library/Application Support/bearscan/runs/` |

The directory is created with mode `0700` and each file with mode `0600`, because a run lists where your
weaknesses are. File names are the run ID, for example `20261129T191011Z-d9ae0a.json`. The format is
described in [Output format](output-format.md).

## What gets scanned

In a git repository, bearscan scans tracked files plus untracked files that are not ignored, so local
`.env` files and `node_modules` covered by `.gitignore` are skipped. Outside git, it walks the tree and
skips common dependency and build directories (`node_modules`, `.venv`, `dist`, `build`, `vendor`, and
similar).

These files are always skipped by the built-in rules: symbolic links, files over 1 MB, binary files,
minified bundles (`*.min.js`, `*.map`), and lockfiles. Lockfiles are still checked for vulnerable versions
by osv-scanner.
