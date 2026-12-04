# Architecture

bearscan is a pipeline of small, specialized stages. Deterministic stages decide what the findings are; the
LLM reviewer only labels them. This split is borrowed from multi-agent security tools, but every stage is
plain, testable Python.

## Pipeline

```mermaid
flowchart LR
    subgraph path ["bearscan scan --path"]
        R[Built-in rules<br/>secrets, JS/TS, Python, LLM] --> M
        T[Installed tools<br/>gitleaks, trufflehog, semgrep,<br/>trivy, osv-scanner] --> N[Normalize<br/>severity, CWE, OWASP] --> M
        D[Deep analysis<br/>route map, triage,<br/>grounded code review] --> M
        M[Refine<br/>merge, file roles] --> I[.bearscanignore] --> V[LLM reviewer<br/>Claude Code, Codex,<br/>Ollama, LiteLLM]
    end
    subgraph url ["bearscan scan --url"]
        W[Built-in web checks<br/>Playwright crawl, headers,<br/>cookies, CORS, API exposure] --> M2
        U[Installed tools<br/>testssl.sh or sslscan,<br/>whatweb, nuclei] --> N2[Normalize] --> M2[Merge] --> I2[.bearscanignore]
    end
    V --> O[Terminal report, JSON,<br/>SARIF, saved run]
    I2 --> O
    O --> P[bearscan report --pdf]
```

For `--path`:

1. **Collect files.** `git ls-files` lists tracked and non-ignored files; outside git, a directory walk
   skips dependency and build folders. Binaries, lockfiles, minified files, symlinks, and files over 1 MB
   are skipped.
2. **Run built-in rules.** Each catalog rule is a regular expression applied line by line. Secret rules
   mask their matches in every line, so later stages only see masked text.
3. **Run external tools.** Each installed tool runs in a private temporary directory with a timeout. Its
   machine-readable output is parsed with typed models and converted into findings. A missing tool is
   reported, a failed tool is warned about, and neither stops the run.
4. **Deep analysis.** With a reviewer, bearscan maps every route and its guards from the code, has the
   reviewer triage the route table, and reviews the riskiest routes with the code they call; only findings
   whose quoted line matches the file are kept (see [Deep analysis](deep-analysis.md)).
5. **Refine.** Findings flagged on the same statement (same file and CWE within three lines) by several
   rules or tools become one, with the others in `related_rules`; each finding gets a file role, and
   non-code roles drop one severity step (never for secrets or dependencies). Then findings are
   deduplicated by fingerprint (secrets by file and value) and sorted.
6. **Suppress.** Entries in `.bearscanignore` mark matching findings as suppressed; they stay in the run.
7. **Review.** Open findings with code context go to the reviewer in batches of 20, production code first.
   Dependency, suppressed, and deep-analysis findings skip it.
8. **Report.** The run is printed (or emitted as JSON), written as SARIF when asked, and saved with private
   file permissions. `--fail-on` sets exit code 3 from the open findings.

For `--url`, the built-in web checks map the site and inspect its responses first, then steps 3, 6, and 8
run with the URL tools; there is no review step.

With `--docker`, steps 1 to 3 run inside the official Kali image (`bearscan scan --no-review --json` with the
repository mounted read-only), and the host runs steps 4 to 8 on the returned findings and the local
repository. Both paths share one finishing function (`finish_code_run`).

## Modules

| Package | Responsibility |
|---|---|
| `bearscan.cli` | Typer commands (`scan`, `setup`, `ignore`, `report`, `update`), option validation, and the live progress display. |
| `bearscan.agents` | `orchestrator` runs the pipeline; `container` runs it inside the Kali image for `--docker`; `reviewer` batches findings for the LLM and applies the verdicts; `planner_worker` lets the LLM choose more URL checks for `--agent`; `prompts` holds their instructions and JSON schemas. |
| `bearscan.installer` | `bearscan setup` and `bearscan update`: install recipes per tool, the plan for the current system (including the browser), the verified osv-scanner download, install-method detection, and the PyPI version check. |
| `bearscan.checks` | Rule loading and validation, the line engine, file collection, secret masking helpers, the refine stage (statement merging and file roles), and the evidence reader that serves masked context to tool adapters. |
| `bearscan.adapters` | One module per external tool, plus detection on `PATH` (`execution`), the registry of tools per target type, and shared mappings (OWASP 2021 to 2025, CWE, CVSS). |
| `bearscan.analysis` | Deep analysis: the Python (AST) and JavaScript route maps with guards and called functions, review-unit packing, the triage and review prompts, quote grounding, and the runner. |
| `bearscan.web` | The built-in `--url` checks: Playwright or HTML crawl, response snapshots, header, cookie, and CORS checks, and API data exposure. |
| `bearscan.llm` | Providers behind one small protocol: Claude Code, Codex, Ollama, and OpenAI-compatible endpoints. |
| `bearscan.report` | Rich terminal report and theme, SARIF writer, PDF report, and the ISO 27001 and SOC 2 mapping. |
| `bearscan.core` | Pydantic models (`Finding`, `ScanRun`, `ToolStatus`), file roles, the ignore file, fingerprints, redaction, process execution, and run storage. |

## Design decisions

- **Severity belongs to the rules.** An LLM that can downgrade a finding can be talked into hiding it, so
  the reviewer can only attach a verdict.
- **Fingerprints survive refactors.** A finding ID hashes the rule, file, and whitespace-normalized line
  rather than the line number, so moving code does not create a "new" finding. Secrets hash the file and
  value instead, which also lets several tools agree on one finding.
- **Adapters are optional and isolated.** Each adapter declares its binaries, install commands, and
  timeout in a `ToolSpec`, and the orchestrator only sees normalized findings and a status. Adding a tool
  touches one new module and the registry.
- **No new runtime dependencies for tools.** Tools are invoked as subprocesses with argument lists and
  their JSON or XML output is parsed with the standard library and pydantic.
- **Local-first reviewers.** The default reviewer reuses the Claude Code or Codex login you already have,
  and Ollama keeps everything on your machine.

## Testing

The suite runs without network access or external tools. Adapters are tested against output captured from
the real tools and trimmed to the relevant rows; providers are tested with recorded responses; the CLI is
tested end to end with Typer's runner; the web checks run against a local insecure fixture site (and a real
Chromium when Playwright is installed). `tests/e2e/kali_smoke.sh` runs every tool from the Kali image
against real inputs, and the Docker workflow also runs the GitHub Action against that image.
