# Output format

`bearscan scan --json` prints a run as JSON on stdout, and every run is also saved to the data directory
(see [Usage](usage.md#saved-runs)). The format is defined by the
[JSON Schema](schema/scan-run.schema.json) in this repository, which is generated from the code and checked
by the test suite.

The schema may gain fields in minor releases; consumers should ignore fields they do not know.

## Run

| Field | Type | Description |
|---|---|---|
| `run_id` | string | `YYYYMMDDTHHMMSSZ-<6 hex>`, also the saved file name. |
| `tool_version` | string | bearscan version that produced the run. |
| `kind` | `"path"` or `"url"` | Which target type was scanned. |
| `target` | string | Absolute repository path, or the URL. |
| `started_at`, `finished_at` | string | ISO 8601 timestamps in UTC. |
| `files_scanned`, `files_skipped` | integer | Files read and skipped by the built-in rules (`0` for URL runs). |
| `coverage` | `"complete"` or `"partial"` | `partial` when some files could not be read, or, for URL runs, when a URL tool was missing or failed. |
| `findings` | array of [Finding](#finding) | Sorted by severity, then path and line. Includes findings dismissed by the reviewer and findings suppressed by `.bearscanignore`. |
| `reviewer` | string or null | Backend that triaged the findings, or `null` if no review ran. |
| `reviewed` | integer | Number of findings that received a review. |
| `review_cost_usd` | number or null | Cost reported by the backend (Claude Code reports one; the others do not). |
| `review_error` | string or null | Why the review failed (the backend stopped, ran out of context, or every batch failed), or `null`. |
| `notes` | array of string | Run notes, such as skipped files, tool notes, and review limits. |
| `tools` | array of [ToolStatus](#toolstatus) | One entry per external tool considered for this run. |

## Finding

| Field | Type | Description |
|---|---|---|
| `id` | string | Stable 16-character fingerprint (see [rules](rules.md#how-secret-rules-avoid-noise)). |
| `rule_id` | string | Built-in rule ID (`py.subprocess-shell`), built-in web check (`web.missing-csp`), deep analysis (`deep.access-control`), or `<tool>.<check>` (`gitleaks.aws-access-token`, `semgrep.<rule>`, `trivy.ds-0002`, `osv-scanner.ghsa-...`, `nuclei.git-config`). |
| `title` | string | Short description. |
| `category` | string | `secrets`, `injection`, `code` (semgrep), `configuration` (trivy), `dependencies` (osv-scanner), `web` (URL checks), and others. |
| `severity` | string | `critical`, `high`, `medium`, `low`, or `info`. |
| `cwe` | string | `CWE-<number>`, or `CWE-noinfo` when a tool gives none. |
| `owasp` | string | OWASP Top 10 2025 category, such as `A05:2025`. |
| `location` | object | `path` (relative to the repository, or the URL), `line`, and `column`, both starting at 1. |
| `evidence` | object | `snippet` (the masked flagged line), `context` (masked surrounding lines), and `context_start` (line number of the first context line). |
| `remediation` | string | What to do about it. |
| `standards` | array of string | Other OWASP labels that apply, such as `API8:2023`, `LLM05:2025`, `LLM10:2026`, or `ASI05:2026`. Empty when none apply. See [standards coverage](rules.md#standards-coverage). |
| `file_role` | string | `code`, `test`, `migration`, `fixture`, `docs`, or `example`, from the path. Non-code roles lower the severity one step, except for secrets and dependencies. See [file roles](rules.md#file-roles-and-merged-findings). |
| `related_rules` | array of string | Other rules or tools that flagged the same statement (or, for nuclei, the same URL) and were merged into this finding. |
| `suppressed` | boolean | `true` when `.bearscanignore` matched. Suppressed findings are left out of the report, the review, SARIF, and `--fail-on`. |
| `review` | object or null | The reviewer's verdict, described below, or `null` when not reviewed. |

### Review

| Field | Type | Description |
|---|---|---|
| `verdict` | string | `true_positive`, `false_positive`, or `uncertain`. |
| `confidence` | number | From 0 to 1. |
| `rationale` | string | Why the reviewer chose this verdict. |
| `counterevidence` | string | The strongest argument against it. |
| `fix` | string | Proposed fix; empty for false positives. |
| `reviewer` | string | Backend name, such as `claude-code`. |

## ToolStatus

| Field | Type | Description |
|---|---|---|
| `name` | string | Tool name, such as `gitleaks` or `testssl.sh`. |
| `state` | string | `ran`, `missing`, `skipped`, or `failed`. |
| `findings` | integer | Results produced, before duplicates were merged. |
| `detail` | string | Install command, skip reason, or error message. |

## Example

A finding from the demo repository, triaged by Claude Code:

```json
{
  "id": "de4e45d9057f868e",
  "rule_id": "js.command-injection",
  "title": "Shell command built from a template or concatenation",
  "category": "injection",
  "severity": "high",
  "cwe": "CWE-78",
  "owasp": "A05:2025",
  "location": { "path": "src/routes/files.js", "line": 5, "column": 3 },
  "evidence": {
    "snippet": "  exec(\"ls \" + req.query.dir, (err, out) => res.send(out));",
    "context_start": 3,
    "context": [
      "",
      "router.get(\"/files\", (req, res) => {",
      "  exec(\"ls \" + req.query.dir, (err, out) => res.send(out));",
      "});",
      ""
    ]
  },
  "remediation": "Use execFile/spawn with an argument array and no shell, and validate each argument against an allow-list.",
  "standards": [],
  "file_role": "code",
  "related_rules": [],
  "suppressed": false,
  "review": {
    "verdict": "true_positive",
    "confidence": 0.97,
    "rationale": "req.query.dir goes straight into exec() through a shell with no sanitization. Any HTTP client can run arbitrary commands, e.g. ?dir=;id.",
    "counterevidence": "Upstream middleware might validate dir, but nothing shown suggests it does.",
    "fix": "Use execFile('ls', ['--', dir]) and restrict dir to an allowlisted base path.",
    "reviewer": "claude-code"
  }
}
```

## Working with runs

Count the open findings (not suppressed, not dismissed) by severity with [jq](https://jqlang.org/):

```bash
bearscan scan --path . --json 2>/dev/null \
  | jq '[.findings[] | select((.suppressed | not) and .review.verdict != "false_positive")]
        | group_by(.severity) | map({severity: .[0].severity, count: length})'
```

List the tools that did not run, with the reason:

```bash
jq -r '.tools[] | select(.state != "ran") | "\(.name): \(.detail)"' run.json
```

## SARIF

`--sarif FILE` writes the open findings as [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/),
valid against the OASIS schema, for GitHub code scanning and other CI tools:

| SARIF | From |
|---|---|
| `tool.driver.rules[]` | One entry per `rule_id`, with the title, remediation as help text, and tags (`security`, CWE, OWASP labels). |
| `rules[].properties.security-severity` | `9.5` critical, `8.0` high, `5.5` medium, `3.0` low, `1.0` info, so code scanning ranks alerts. |
| `results[].level` | `error` for critical and high, `warning` for medium, `note` for low and info. |
| `results[].locations[]` | The relative path and line, or the URL for `--url` findings. |
| `results[].partialFingerprints["bearscan/v1"]` | The finding `id`, so the same finding keeps its alert across runs. |
| `results[].message` | The title, plus the reviewer's rationale when there is one. |

Suppressed and dismissed findings are not written.
