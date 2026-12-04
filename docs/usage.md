# Usage

```text
bearscan scan [--path DIR | --url URL] [OPTIONS]
bearscan setup [--dry-run] [--yes]
bearscan ignore [FINGERPRINT...] [--dismissed] [--path DIR] [--reason TEXT] [--yes]
bearscan report --pdf FILE [--path DIR | --url URL | --run ID]
bearscan update [--check]
bearscan model (list | serve [--model ALIAS] [--port N])
```

| Command | What it does |
|---|---|
| `scan` | Audits a repository or a URL. Covered in most of this page. |
| `setup` | Installs the missing external tools and the browser for `--url` crawling; see [Installation](installation.md#let-bearscan-install-them). |
| `ignore` | Records accepted findings in `.bearscanignore` so later runs suppress them; see [Cutting noise](#cutting-noise). |
| `report` | Turns a saved run into an executive PDF; see [PDF report](#pdf-report). |
| `update` | Upgrades bearscan with the tool that installed it; see [Updating](#updating). |
| `model` | Lists and serves a local GGUF reviewer (llama.cpp) for `--llm llama`; see [Local model](local-model.md). |

Choose one scan target:

- `--path DIR` audits a local repository. Built-in rules always run; gitleaks, trufflehog, semgrep, trivy,
  and osv-scanner run when installed; the LLM reviewer triages the results. Without `--path` or `--url`,
  bearscan audits the current directory, so `bearscan scan` from inside a repository is enough.
- `--url URL` checks a dev or staging environment **you own or are authorized to test**. bearscan maps the
  site with a headless browser and checks headers, cookies, CORS, and data exposed by its API calls, then
  runs testssl.sh, sslscan, whatweb, and nuclei when installed.

## Examples

```bash
# Full audit of the repository you are in, triaged by Claude Code
cd my-repo
bearscan scan

# Same, for a repository somewhere else
bearscan scan --path ./my-repo

# Deterministic checks only: no LLM involved
bearscan scan --path ./my-repo --no-review

# Deep analysis over more routes of a large application (default budget: 20)
bearscan scan --deep-budget 60

# Triage with Codex, a local Ollama model, or a LiteLLM proxy
bearscan scan --path ./my-repo --llm codex
bearscan scan --path ./my-repo --llm ollama --model qwen2.5-coder:14b
bearscan scan --path ./my-repo --llm litellm --model ollama/llama3.1 --llm-base-url http://localhost:4000/v1

# Fully offline triage with a local GGUF model (llama.cpp): serve once, then scan
bearscan model serve                                   # terminal 1: download (first run) + serve
bearscan scan --path ./my-repo --llm llama             # terminal 2

# Or one command: start the local server just for this scan and stop it after
bearscan scan --path ./my-repo --llm llama --serve --model cyber-tiel

# Machine-readable output (the report goes to stderr, JSON to stdout)
bearscan scan --path ./my-repo --json > run.json

# CI: SARIF for code scanning, and a failing exit code for high or critical findings
bearscan scan --no-review --sarif bearscan.sarif --fail-on high

# Staging: browser crawl, headers, cookies, CORS, API data exposure, TLS, and exposed files
bearscan scan --url https://staging.example.com

# Same, then let the LLM choose more checks for the pages it found
bearscan scan --url https://staging.example.com --agent planner-worker

# Run every tool inside the official Kali image; the review still runs on your machine
bearscan scan --docker

# Accept what the reviewer dismissed, then build the PDF for the last run
bearscan ignore --dismissed
bearscan report --pdf bearscan-report.pdf
```

## Options

| Option | Default | Description |
|---|---|---|
| `--path DIR` | current directory | Local repository to audit. Must be an existing directory. |
| `--url URL` | | `http://` or `https://` URL to check instead of a repository. Embedded credentials (`user:pass@`) are refused. |
| `--review / --no-review` | `--review` | Let an LLM triage the findings. Applies to `--path` only. |
| `--llm NAME` | `claude-code` | Reviewer backend: `claude-code`, `codex`, `ollama`, `llama` (local GGUF via llama.cpp), or `litellm`. |
| `--model NAME` | backend default | Model passed to the backend. Required for `litellm`. |
| `--llm-base-url URL` | backend default | Endpoint for `ollama` (`http://localhost:11434`), `llama` (`http://localhost:8080/v1`), or `litellm` (`http://localhost:4000/v1`). |
| `--serve` | off | `--llm llama` only: start a local `llama-server` (model from `--model`, default `qwen-coder`) just for this scan and stop it after. Reuses a server already running at the base URL instead of starting a second one. |
| `--max-review N` | `60` | Most findings sent to the reviewer, from 1 to 500. The rest stay unreviewed. |
| `--deep / --no-deep` | `--deep` | [Deep analysis](deep-analysis.md): map every route and its guards, then have the reviewer read the riskiest routes with the code they call. Needs `--review`; path scans only. |
| `--deep-budget N` | `20` | Most triage calls plus review units for deep analysis, from 1 to 500. A unit may add one follow-up call. |
| `--agent planner-worker` | off | `--url` only: after the normal checks, the LLM chooses which pages to check next with nuclei, whatweb, and ZAP (when installed). It can only pick from those tools and the pages bearscan mapped on the target. Does not work with `--no-review` or `--docker`. |
| `--agent-iterations N` | `5` | Most times the agent plans new checks, from 1 to 20. It stops earlier when nothing is left to check. |
| `--agent-intents N` | `5` | Most checks the agent runs per plan, from 1 to 20. Each nuclei check takes a few minutes, because requests are capped at 20 per second. |
| `--json` | off | Print the run as JSON on stdout instead of the terminal report. |
| `--sarif FILE` | | Also write the open findings as [SARIF 2.1.0](output-format.md#sarif) for GitHub code scanning and other CI tools. |
| `--fail-on SEVERITY` | | Exit with code `3` when an open finding is this severe or worse: `critical`, `high`, `medium`, `low`, or `info`. |
| `--ignore-file FILE` | `<repo>/.bearscanignore` | Ignore file to apply instead of the repository's own. |
| `--verify-secrets` | off | Let trufflehog check candidate secrets with their providers. This **sends the candidates** to those providers; see the [security model](security-model.md#what-leaves-your-machine). |
| `--docker` | off | Run the tools inside the bearscan Kali image (see [Docker](docker.md)). The LLM review and the ignore file still apply on your machine. |
| `--version` | | Print the version and exit. |
| `--help` | | Show help for a command. |

An *open* finding is one that is not suppressed by `.bearscanignore` and not dismissed by the reviewer as a
false positive.

### Environment variables

| Variable | Same as |
|---|---|
| `BEARSCAN_LLM_PROVIDER` | `--llm` |
| `BEARSCAN_LLM_MODEL` | `--model` |
| `BEARSCAN_LLM_BASE_URL` | `--llm-base-url` |
| `BEARSCAN_LLM_API_KEY` | Bearer key for `litellm`. It has no flag on purpose, so it never lands in shell history. |
| `BEARSCAN_DOCKER_IMAGE` | Image used by `--docker` instead of `ghcr.io/cristhianzl/bearscan:<version>`. |
| `BEARSCAN_CHROMIUM` | Chromium or Chrome executable for the `--url` browser crawl, instead of Playwright's own download. |

Command-line options take precedence over environment variables.

## Reading the report

While a scan runs, a small walking bear shows what bearscan is doing: a description that changes every few
seconds, and below it, in grey, the real current stage (such as `Running semgrep`) and the elapsed time. It
disappears when the report prints, and it is not shown when the output is not a terminal.

The terminal report has four parts:

1. **Summary panel:** the target, how many files were scanned or skipped, review status and cost, which
   external tools ran (with their finding counts), and a count per severity.
2. **Findings table:** every open finding, sorted by severity, with its location and review verdict. A tag
   after the title shows a non-code file role (`test`, `migration`, `fixture`, `docs`, `example`) and how
   many other rules flagged the same statement (`+2 rules`).
3. **Detail panels** for up to ten critical and high findings: the masked evidence line, the reviewer's
   rationale, the fix, the CWE and OWASP labels, and the other rules that agreed (`also`).
4. **Notes:** files skipped by `.gitignore`, findings suppressed by `.bearscanignore`, tool notes (such as
   the testssl.sh grade or the pages the browser mapped), and one line per external tool that did not run,
   with the reason or the install command.

Review verdicts read as follows:

| Verdict | Meaning |
|---|---|
| likely real (NN%) | The reviewer thinks an attacker could plausibly use it. |
| uncertain (NN%) | The evidence shown is not enough to decide. Look at it yourself. |
| false positive | Test fixture, example, public-by-design value, sanitized input, or dead code. Hidden from the table. |
| not reviewed | Review was off, skipped, beyond `--max-review`, or the finding is a dependency or URL finding. |

## Cutting noise

bearscan removes most repeated and low-value findings on its own, before anything is reviewed:

- **One finding per statement.** When several rules or tools flag the same statement (same file and
  CWE, within three lines), the most severe one is kept and the others are listed in `related_rules`.
  Secrets, dependencies, and URL findings are never merged this way.
- **File roles.** Findings in tests, migrations, fixtures, docs, and examples drop one severity level and
  carry their role, so production code comes first. Secrets and vulnerable dependencies keep their
  severity wherever they are.
- **semgrep audit rules** (hints for a manual look, not detections) are reported as `low`.
- **Local database URLs** such as `postgres://user:pass@localhost/db` are not reported as leaked
  credentials.

What remains, you can accept per repository in `.bearscanignore`, a file you commit next to your code:

```text
# Fingerprints: the finding ID from the JSON output (16 hex characters)
3f2a9c0d1b7e4a55  # accepted: demo key, revoked
# A rule anywhere, or a rule in some paths (glob patterns, matched together on one line)
rule:py.subprocess-shell
rule:semgrep.* path:scripts/*
path:legacy/*
```

Suppressed findings stay in the JSON with `"suppressed": true`, so the decision stays auditable, but they
are left out of the table, the review, SARIF, and `--fail-on`. `bearscan ignore` writes the file for you:

```bash
bearscan ignore 3f2a9c0d1b7e4a55 --reason "demo key, revoked"   # specific findings
bearscan ignore --dismissed                                    # what the reviewer called false positive in the last run
```

Malformed lines are reported as notes and skipped.

## CI pipelines

`--sarif FILE` writes the open findings as SARIF 2.1.0 with a `security-severity` per result, so GitHub
code scanning sorts them by severity. `--fail-on high` makes the step fail (exit code `3`) while any open
high or critical finding remains. The [GitHub Action](ci.md) wraps both and runs every tool from the Kali
image.

## PDF report

`bearscan report --pdf FILE` turns a saved run into a document for people who will not read a terminal:

- severity counts, the scan facts (target, tools, review), and the top risks;
- coverage per OWASP Top 10 2025 category, and per API Security 2023, LLM, and Agentic label;
- every open finding, and the detail of up to 25 critical and high ones with masked evidence, the
  reviewer's rationale, and the fix;
- the related ISO/IEC 27001:2022 Annex A controls and SOC 2 criteria, to help prepare audit evidence (it is
  not an audit opinion);
- the methodology: tools, what was suppressed or dismissed, and the scan notes.

By default it uses the latest run of the current directory. Use `--path DIR` or `--url URL` for another
target, or `--run ID` for a specific run.

## Updating

```bash
bearscan update --check   # only tell me
bearscan update           # upgrade
```

`bearscan update` asks PyPI for the latest release and upgrades with the tool that installed bearscan:
`uv tool install --force --refresh-package bearscan bearscan@latest` (keeping the `browser` extra when it
is installed, and refreshing uv's cached copy of the package index),
`pipx upgrade bearscan`, or `pip install --upgrade bearscan`. It then checks the installed version and
tells you if the upgrade did not take.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The command finished. Findings do not change the exit code unless you pass `--fail-on`. |
| `1` | Unexpected error, the `--docker` container failed, `bearscan setup` could not install a tool, or `bearscan update` could not upgrade. |
| `2` | Invalid usage: both `--path` and `--url`, an invalid `--url`, a missing `--path`, `litellm` without `--model`, or no saved run for `bearscan report`. |
| `3` | `--fail-on` matched: an open finding at or above that severity remains. |

## Saved runs

Every run is saved as JSON, whatever the output mode:

| Platform | Directory |
|---|---|
| Linux | `~/.local/share/bearscan/runs/` |
| macOS | `~/Library/Application Support/bearscan/runs/` |

The directory is created with mode `0700` and each file with mode `0600`, because a run lists where your
weaknesses are. File names are the run ID, for example `20261129T191011Z-d9ae0a.json`. The format is
described in [Output format](output-format.md). `bearscan report` and `bearscan ignore --dismissed` read
these runs.

## What gets scanned

In a git repository, bearscan scans tracked files plus untracked files that are not ignored, so local
`.env` files and `node_modules` covered by `.gitignore` are skipped. Outside git, it walks the tree and
skips common dependency and build directories (`node_modules`, `.venv`, `dist`, `build`, `vendor`, and
similar).

These files are always skipped by the built-in rules: symbolic links, files over 1 MB, binary files,
minified bundles (`*.min.js`, `*.map`), and lockfiles. Lockfiles are still checked for vulnerable versions
by osv-scanner.

For `--url`, the browser stays on the target's origin, follows up to 15 pages, and records the documents
and API calls they load. Without Playwright installed, bearscan reads the HTML links instead and says so in
the notes.
