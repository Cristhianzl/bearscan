# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.0] - 2026-12-04

### Added

- `bearscan scan --url URL --agent planner-worker`: after the normal checks, the LLM chooses which of the mapped
  pages to check next with nuclei, whatweb, and ZAP. It can only pick from those tools and from the target's own
  pages, and every finding comes from a tool's output.

### Security

- nuclei now only sends read requests (GET, HEAD, OPTIONS) to the `--url` target. Its misconfiguration templates
  include some that create an account, log in, or delete a record, and they ran on every URL scan until now. The
  templates that send a token found on a page to its provider no longer run either.

## [0.8.0] - 2026-12-04

### Added

- Groundwork for testing running applications you own: saved login sessions, access-control checks between two
  accounts, redacted request and response evidence, an OWASP ZAP adapter, retests, a route coverage ledger, and
  a benchmark runner. These are internal modules, and no `bearscan` command uses them yet. The plan is in
  `docs/dynamic-testing-roadmap.md`.

## [0.7.0] - 2026-11-30

### Fixed

- `--llm llama` triaged nothing on real repositories. `bearscan model serve` and `--serve` started llama.cpp
  with an 8192-token context split across four parallel slots, while bearscan's prompts reach about 40,000
  tokens, so deep analysis failed with context errors and every review batch was cut off before its JSON
  answer. Each catalog model now has its own context (65,536 tokens for `cyber-tiel`, 32,768 with a q8_0
  cache for `qwen-coder`), the server runs a single slot, and the vision projector that `-hf` downloads is no
  longer loaded.
- Built-in code rules no longer fire inside comments, docstrings, or Python string literals: `eval (` in a
  docstring, a log message that mentions `shell=True`, a docstring example with `.execute(f"...")`, or a
  comment saying the code never uses `dangerouslySetInnerHTML`. Secret rules still match everywhere.
- A one-line placeholder private key (`"-----BEGIN PRIVATE KEY-----\nMIGT...\n-----END PRIVATE KEY-----"`)
  and a `"$VAR"` reference assigned to a password are no longer reported as secrets.

### Changed

- With `--llm llama`, bearscan asks the server for its context window, warns before the scan when it is below
  32,768 tokens, sends findings in batches of 5 and requests one at a time, and leaves out deep-analysis
  follow-up files that would not fit. It also turns the model's thinking mode off: thinking made each batch
  take 2.5 to 5 minutes on a laptop instead of about 30 seconds.
- A context-window error now stops the review or the deep analysis at once with a clear message instead of
  failing on every remaining request. When no finding could be triaged, the summary shows
  `Review failed: <reason>`, and the JSON run has a new `review_error` field.

## [0.6.0] - 2026-11-30

### Added

- `bearscan scan --llm llama --serve`: start a local llama.cpp server just for this scan and stop it when the
  scan finishes, so the local reviewer works from a single command. The model comes from `--model` (default
  `qwen-coder`). If a server is already running at the base URL, `--serve` reuses it and leaves it running.

## [0.5.0] - 2026-11-30

### Added

- Local GGUF reviewer backend `--llm llama`, which triages findings with a local
  [llama.cpp](https://github.com/ggml-org/llama.cpp) server over its OpenAI-compatible API (default
  `http://localhost:8080/v1`). The code never leaves the machine and there is no API cost. It is fully
  optional: without a server running, the review is skipped and the deterministic scan is unchanged.
- `bearscan model` command: `model list` shows the bundled GGUF catalog, and `model serve` downloads (via
  llama.cpp's `-hf` cache) and serves a model. The recommended default is a mainstream coder
  (`qwen-coder`); the security-focused `cyber-tiel` is an opt-in, uncensored/abliterated build.

## [0.4.0] - 2026-11-30

### Added

- Deep analysis, on by default for path scans with a reviewer (including `--docker`). bearscan maps every
  route from the code (FastAPI, Starlette, Flask, Express, Koa, Fastify, Hono, Next.js route handlers and
  `pages/api`, Supabase Edge Functions) with its full URL across router prefixes and `include_router`
  chains, the guards that protect it (shared dependency lists and factories such as
  `Depends(require_level("admin"))` included), and the functions it calls across files. The reviewer
  triages the route table, then reads the riskiest routes with that code and the authentication modules,
  looking for missing ownership checks (IDOR), missing authentication or role checks, injection, SSRF, data
  exposure, mass assignment, business-logic flaws, file handling, cryptography, and configuration issues.
- Every deep finding quotes the exact line it is about; bearscan checks the quote against the file and
  discards anything that does not match. Findings carry counterevidence, a confidence, the smallest fix,
  and an automated test that proves the problem, and skip the triage reviewer. OWASP labels come from the
  category, critical needs 80% confidence, and answers below 40% are dropped.
- `--deep/--no-deep` and `--deep-budget N` (default 20 triage calls plus review units).
- The reviewer may ask once per unit for up to five more files; bearscan sends only source code that is
  part of the scan, never `.env` files, keys, credentials, or configuration.

### Fixed

- trivy timed out on repositories with large `node_modules` folders (it does not read `.gitignore`), most
  often inside the Kali container. It now skips the dependency and build folders bearscan ignores and gets
  its own 14-minute limit; on a real repository with 1.6 GB of `node_modules` it went from failing to
  finishing in seconds.

## [0.3.1] - 2026-11-30

### Fixed

- `bearscan setup` on macOS installed nothing when one tool had no Homebrew formula: Homebrew aborts the
  whole `brew install` for one unknown name, and WhatWeb is not in Homebrew. Each formula is now checked
  first, and WhatWeb is built from its pinned v0.6.4 release with Homebrew Ruby.
- `bearscan setup` on Debian and Ubuntu left trufflehog, trivy, and nuclei to install by hand because apt
  does not package them, and installed a gitleaks too old for `gitleaks git`, so gitleaks always failed.
  It now installs the official release binaries of gitleaks (on every Linux) and of trufflehog, trivy, and
  nuclei (when apt lacks them), verified against the published SHA-256.
- The `--url` browser on Debian and Ubuntu without a `chromium` package is installed with `libatomic1` and
  `playwright install --with-deps`, so Playwright's driver and Chromium have the libraries they need.
- A `--url` scan crashed when Playwright's driver could not start; it now falls back to reading HTML and
  says why in the notes.
- `bearscan update` with uv could reinstall the old release for a few minutes after a new one was published,
  because uv reused its cached package index. It now refreshes it, and the message for an upgrade that did
  not take explains this case.

## [0.3.0] - 2026-11-29

### Added

- Built-in `--url` checks that need no external tool: a headless Chromium (Playwright) maps up to 15
  same-origin pages and the API calls they make, then bearscan checks security headers, cookie flags, CORS
  (with a test `Origin`), sensitive fields such as `password_hash` in JSON responses (API3:2023), and secrets
  in API responses, masked. Without Playwright it reads HTML links instead. Install it with
  `bearscan[browser]` or `bearscan setup`.
- trivy for infrastructure-as-code misconfigurations (Dockerfiles, Kubernetes, Helm, Terraform,
  CloudFormation) on `--path`, and nuclei with read-only exposure templates (`.env`, `.git/config`, and
  similar) on `--url`. Both are installed by `bearscan setup` and shipped in the Kali image.
- `--sarif FILE` writes the open findings as SARIF 2.1.0 for GitHub code scanning, with
  `security-severity` scores and stable fingerprints.
- `--fail-on SEVERITY` exits with code 3 when an open finding at or above that severity remains.
- A GitHub Action (`uses: cristhianzl/bearscan@v0.3.0`) that runs the Kali image on the checked-out
  repository or a URL, writes SARIF, and fails on the chosen severity.
- `.bearscanignore` to accept findings per repository by fingerprint, rule, or path glob. Suppressed
  findings stay in the JSON with `"suppressed": true` and are left out of the report, the review, SARIF,
  and `--fail-on`. `bearscan ignore` writes the file, and `bearscan ignore --dismissed` records what the
  reviewer called false positive in the last run. `--ignore-file` points to another file.
- `bearscan report --pdf FILE`: an executive PDF of a saved run with severity counts, top risks, OWASP Top 10
  2025 and API/LLM/Agentic coverage, the findings, details of critical and high ones, the related ISO/IEC
  27001:2022 and SOC 2 controls, and the methodology.
- `bearscan update` upgrades bearscan with the tool that installed it (uv, pipx, or pip) and checks that the
  new version took; `--check` only reports.
- `--verify-secrets` lets trufflehog confirm candidate secrets with their providers; confirmed ones become
  critical *Live secret confirmed by its provider* findings.
- `file_role`, `related_rules`, and `suppressed` fields on every finding.
- A live progress display: a walking bear, a description of the work that changes every few seconds, and the
  real current stage with the elapsed time. It is hidden when the output is not a terminal.
- `bearscan scan --docker` streams each stage from inside the container (`Running gitleaks`,
  `Running semgrep`, ...) to the progress display, and downloads the image first with its own message.

### Changed

- Far fewer false positives before any LLM is involved:
  - Findings on the same statement (same file and CWE within three lines) from several rules or tools are
    merged into one, keeping the most severe and listing the others in `related_rules`.
  - Findings in tests, migrations, fixtures, docs, and examples drop one severity level and show their role.
    Secrets and vulnerable dependencies keep their severity anywhere.
  - semgrep audit rules are reported as low, since they ask for a manual look rather than detect a flaw.
  - Database URLs pointing at `localhost`, `127.0.0.1`, `0.0.0.0`, `[::1]`, or `host.docker.internal` are no
    longer reported as leaked credentials.
  - The reviewer sees production code first.
- testssl.sh header rows are no longer reported, because the built-in web checks cover headers on every URL
  scan. TLS rows now carry CWE-326 by default.
- The Kali image now includes trivy, nuclei (with templates), Chromium, and Playwright. It is about 1 GB to
  download and 3.7 GB on disk.
- `bearscan setup` also installs the browser for `--url`: Playwright in bearscan's environment, plus Kali's
  `chromium` package or Playwright's Chromium download. A system Chromium is used automatically when
  Playwright has no browser of its own; `BEARSCAN_CHROMIUM` picks one explicitly.
- `bearscan scan --docker` now says the scan runs in a local Kali container and names the image it downloads,
  instead of "Scanning inside ghcr.io/...", which read as if the code were scanned on GitHub.

## [0.2.0] - 2026-11-29

### Added

- `bearscan setup` installs the missing external tools: one `brew install` on macOS, and `apt-get`, `pipx`
  (or `uv`), and a SHA-256-verified osv-scanner download on Kali, Debian, and Ubuntu. `--dry-run` only shows
  the plan and `--yes` skips the confirmation.
- `bearscan scan --docker` runs every tool inside the official Kali image with the repository mounted
  read-only, then triages the findings on the host with your own reviewer. `BEARSCAN_DOCKER_IMAGE` selects
  another image.
- A Kali Linux image with bearscan and all seven tools, published to `ghcr.io/cristhianzl/bearscan` for
  amd64 and arm64 on every release.
- An end-to-end workflow that runs every tool inside the image against real inputs on each change and every
  week, to catch tools whose output format changes.
- Ten rules for LLM and AI agent applications: model output executed as code or rendered as raw HTML, agents
  given shell or code interpreter tools, dangerous-code and unsafe-deserialization opt-ins, models loaded with
  `trust_remote_code=True` or pickle, LLM SDKs and provider keys exposed to browsers, and user input placed in
  system prompts.
- A `standards` field on every finding with the other OWASP lists it belongs to: API Security Top 10 2023,
  Top 10 for LLM Applications 2025 and 2026, and Top 10 for Agentic Applications 2026. Tool findings get
  labels from their CWE, and the report shows them next to the CWE and OWASP 2025 category.

## [0.1.2] - 2026-11-29

### Changed

- `bearscan scan` without `--path` or `--url` now audits the current directory, so running it from inside a
  repository is enough. Passing both options is still an error.

## [0.1.1] - 2026-11-29

### Fixed

- The PyPI project page now shows the banner, the demo, and working documentation links: the README uses
  absolute URLs, and its pipeline diagram is plain text instead of Mermaid, which PyPI does not render.

## [0.1.0] - 2026-11-29

First public release.

### Added

- `bearscan scan --path` audits a local repository with 37 built-in rules for leaked secrets,
  JavaScript/TypeScript, and Python, each mapped to CWE and OWASP Top 10 2025.
- Secret detection that masks values everywhere (`AKIA...[redacted:20]`), skips placeholders and
  low-entropy strings, classifies Supabase JWTs (`service_role` is critical, `anon` is ignored), and
  catches unquoted `KEY=value` credentials.
- LLM triage of every finding as *likely real*, *false positive*, or *uncertain*, with a confidence, a
  rationale, counterevidence, and a fix. Backends: Claude Code CLI (default, runs headless with no
  tools), Ollama, and any LiteLLM or OpenAI-compatible endpoint.
- Automatic use of external tools found on `PATH`: gitleaks and trufflehog for secrets in git history,
  semgrep for AST-based analysis, and osv-scanner for vulnerable dependencies.
- `bearscan scan --url` for dev and staging URLs, using testssl.sh (or sslscan as a fallback) for TLS and
  certificates, and whatweb for server version disclosure.
- One finding per secret across all tools, and semgrep results dropped when a built-in rule already
  flags the same line and CWE.
- Rich terminal report, `--json` output, and a private JSON copy of every run in the user data
  directory.
- Kali Linux support, including install instructions for every external tool.
- Published on PyPI: `pipx install bearscan`.

[Unreleased]: https://github.com/cristhianzl/bearscan/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/cristhianzl/bearscan/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/cristhianzl/bearscan/compare/v0.7.0...v0.8.0
[0.4.0]: https://github.com/cristhianzl/bearscan/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/cristhianzl/bearscan/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/cristhianzl/bearscan/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/cristhianzl/bearscan/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/cristhianzl/bearscan/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/cristhianzl/bearscan/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/cristhianzl/bearscan/releases/tag/v0.1.0
