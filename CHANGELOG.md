# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-11-29

### Added

- A live progress display: a walking bear, a description of the work that changes every few seconds, and the
  real current stage with the elapsed time. It is hidden when the output is not a terminal.
- `bearscan scan --docker` streams each stage from inside the container (`Running gitleaks`,
  `Running semgrep`, ...) to the progress display, and downloads the image first with its own message.

### Changed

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

[Unreleased]: https://github.com/cristhianzl/bearscan/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/cristhianzl/bearscan/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/cristhianzl/bearscan/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/cristhianzl/bearscan/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/cristhianzl/bearscan/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/cristhianzl/bearscan/releases/tag/v0.1.0
