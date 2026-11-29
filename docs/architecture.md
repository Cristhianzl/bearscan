# Architecture

bearscan is a pipeline of small, specialized stages. Deterministic stages decide what the findings are; the
LLM reviewer only labels them. This split is borrowed from multi-agent security tools, but every stage is
plain, testable Python.

## Pipeline

```mermaid
flowchart LR
    subgraph path ["bearscan scan --path"]
        R[Built-in rules<br/>secrets, JS/TS, Python] --> M
        T[Installed tools<br/>gitleaks, trufflehog,<br/>semgrep, osv-scanner] --> N[Normalize<br/>severity, CWE, OWASP 2025] --> M
        M[Merge duplicates] --> V[LLM reviewer<br/>Claude Code, Codex,<br/>Ollama, LiteLLM]
    end
    subgraph url ["bearscan scan --url"]
        U[Installed tools<br/>testssl.sh or sslscan,<br/>whatweb] --> N2[Normalize] --> M2[Merge duplicates]
    end
    V --> O[Terminal report<br/>JSON output<br/>saved run]
    M2 --> O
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
4. **Merge.** Findings are deduplicated by fingerprint (secrets by file and value). On one line and CWE,
   the most targeted built-in finding is kept, and semgrep results already covered by a built-in rule are
   dropped.
5. **Review.** Findings with code context go to the reviewer in batches of 20. Dependency findings skip it.
6. **Report.** The run is printed (or emitted as JSON) and saved with private file permissions.

For `--url`, steps 3, 4, and 6 run with the URL tools; there is no review step.

With `--docker`, steps 1 to 4 run inside the official Kali image (`bearscan scan --no-review --json` with the
repository mounted read-only), and the host runs steps 5 and 6 on the returned findings. The review stage is
the same function either way.

## Modules

| Package | Responsibility |
|---|---|
| `bearscan.cli` | Typer command, option validation, and the live progress display. |
| `bearscan.agents` | `orchestrator` runs the pipeline; `container` runs it inside the Kali image for `--docker`; `reviewer` batches findings for the LLM and applies the verdicts; `prompts` holds the reviewer instructions and JSON schema. |
| `bearscan.installer` | `bearscan setup`: install recipes per tool, the plan for the current system, and the verified osv-scanner download. |
| `bearscan.checks` | Rule loading and validation, the line engine, file collection, secret masking helpers, and the evidence reader that serves masked context to tool adapters. |
| `bearscan.adapters` | One module per external tool, plus detection on `PATH` (`execution`), the registry of tools per target type, and shared mappings (OWASP 2021 to 2025, CWE, CVSS). |
| `bearscan.llm` | Providers behind one small protocol: Claude Code, Codex, Ollama, and OpenAI-compatible endpoints. |
| `bearscan.report` | Rich terminal report and theme. |
| `bearscan.core` | Pydantic models (`Finding`, `ScanRun`, `ToolStatus`), fingerprints, redaction, process execution, and run storage. |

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
tested end to end with Typer's runner. End-to-end runs against real tools were done on Kali Linux in a
container with all seven tools installed.
