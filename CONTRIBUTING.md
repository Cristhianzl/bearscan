# Contributing to bearscan

Thanks for helping make bearscan better. Bug reports, rule reports, new rules, new tool adapters, and
documentation fixes are all welcome.

## Ground rules

- Be kind and follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), never in a
  public issue.
- Open an issue before starting a large change, so we can agree on the approach first.
- Write code, comments, docs, and commit messages in English.

## Development setup

You need Python 3.12 or newer, [uv](https://docs.astral.sh/uv/), and git.

```bash
git clone https://github.com/cristhianzl/bearscan.git
cd bearscan
uv sync
uv run bearscan --version
```

Run the same checks as CI before you open a pull request:

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy
uv run pytest
```

The external tools are optional for development. The test suite never runs them: adapters are tested
against recorded tool output. To check the real tools, build the Kali image and run the end-to-end script,
as the Docker workflow does:

```bash
docker build -t bearscan:local .
tests/e2e/kali_smoke.sh bearscan:local
```

To try the built-in web checks locally, `uv sync --extra browser` installs Playwright, and
`tests/e2e/fixture_site.py 8088` serves a deliberately insecure site to scan with
`uv run bearscan scan --url http://localhost:8088/ --no-review`.

## Project layout

```text
src/bearscan/
├── cli/          Typer commands (scan, setup, ignore, report, update) and the live progress display
├── agents/       orchestrator (runs the pipeline), the Kali container runner, and the LLM reviewer
├── checks/       built-in rule engine, the refine stage, and the TOML rule catalogs in checks/catalog/
├── adapters/     one module per external tool, plus detection and normalization
├── web/          built-in --url checks: browser crawl, headers, cookies, CORS, API exposure
├── installer/    bearscan setup and bearscan update
├── llm/          Claude Code, Codex, Ollama, and OpenAI-compatible providers
├── report/       terminal report, SARIF, PDF, and the compliance mapping
└── core/         models, file roles, ignore file, fingerprints, redaction, run storage
tests/            pytest suite; support.py holds shared fixtures and fakes; e2e/ holds the Kali smoke test
docs/             user documentation
action.yml        the GitHub Action (runs scripts/action-scan.sh)
```

See [docs/architecture.md](docs/architecture.md) for how a scan flows through these modules.

## Adding or changing a built-in rule

Rules live in `src/bearscan/checks/catalog/secrets.toml`, `javascript.toml`, `python.toml`, and `llm.toml`.
Each rule is a TOML table:

```toml
[[rule]]
id = "py.subprocess-shell"            # <catalog>.<name>, lowercase, unique
title = "subprocess call with shell=True"
category = "injection"
severity = "high"                     # critical, high, medium, low, or info
cwe = "CWE-78"
owasp = "A05:2025"                    # OWASP Top 10 2025 category
extensions = [".py"]                  # omit to apply to every text file
pattern = '''\bshell\s*=\s*True\b'''
remediation = "Pass the command as a list of arguments without a shell, and validate user-influenced arguments against an allow-list."
```

Any rule can set `unless`, a pattern that skips lines matching it. Set `code_only = true` when the match
always starts at code syntax (a call, a keyword argument, an assignment), so hits in comments and in Python
strings and docstrings are skipped; leave it off when the rule must see inside strings. Secret rules can also set
`secret = true` (mask the match), a named group `(?P<secret>...)` to mask
only part of it, `fallback = true` (run after the specific rules and skip what they already matched),
`min_entropy`, `redact_context = true`, and `classifier = "jwt"`. Add `standards = ["API8:2023", ...]` when
the rule also matches the OWASP API Security, LLM, or Agentic lists. The full field list is in
[docs/rules.md](docs/rules.md#rule-format).

Every new or changed rule needs tests in `tests/test_engine.py`: one case that must match and one
look-alike that must not. Build fake secrets by concatenation (`"AKIA" + "..."`) so the test file never
contains a string that looks like a real credential. Then add the rule to the tables in
[docs/rules.md](docs/rules.md); a test fails if a rule is missing there.

## Adding an external tool adapter

1. Create `src/bearscan/adapters/<tool>.py` with a `SPEC` (`ToolSpec`: name, binaries, install commands
   for Linux and macOS, timeout) and a `run_<tool>(context)` function that returns a `ToolOutcome`.
2. Parse the tool's machine-readable output with pydantic models based on `ToolModel`, and map every
   result to a `Finding` with a severity, CWE, and OWASP 2025 category. Mask secrets before they reach
   a `Finding`.
3. Raise `ToolError` when the tool fails and `ToolSkippedError` when it does not apply to the target.
4. Register it in `adapters/registry.py`, and add an install recipe in `installer/recipes.py` (for a
   GitHub release binary, also its asset and checksum names in `installer/release.py`).
5. Test the parser with real output captured from the tool (trimmed, with fake secrets), plus the
   success, failure, and skip paths.
6. Document it in [docs/external-tools.md](docs/external-tools.md), including what it sends over the
   network, add it to the `Dockerfile`, and extend `tests/e2e/kali_smoke.sh` to expect it.

## Code style

- Strict typing: mypy runs in strict mode, so type every public function.
- Small modules with a single responsibility; keep files under 500 lines.
- No comments that restate the code. Add a short `# Why:` comment only when the reason is not obvious.
- Use `pathlib` and pass `encoding="utf-8"` to every text read and write.
- Never use `shell=True`; pass subprocess arguments as a list.
- Test names follow `test_should_<behavior>_when_<condition>` and the Arrange-Act-Assert layout.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`,
  `refactor:`, `test:`, or `chore:`, with an imperative subject of 50 characters or fewer.
- Keep each pull request focused on one change, and fill in the template.
- Add a line under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for any user-visible change.
- Update the docs in the same pull request when behavior changes.

## Releasing (maintainers)

1. If the release changes the local reviewer (`--llm llama`, `bearscan model`, the review or deep-analysis
   prompts, batch sizes, or context budgets), run it with the real model on a repository of real size first:
   `bearscan scan --path <repo> --llm llama --serve --model <alias>`. The summary must show findings triaged
   (not `failed`), `deep-analysis` must have run, and the notes must hold no context errors. A stub server or
   a one-file fixture cannot reveal a context window that is too small.
2. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new version heading and update the links.
3. Bump `version` in `pyproject.toml`, run `uv lock`, and merge to `main`.
4. Publish a GitHub release whose tag is `v<version>` and whose notes are that version's changelog
   section. The release workflow checks that the tag matches the package version, builds the sdist and
   wheel once, publishes them to PyPI through Trusted Publishing (the `pypi` environment), attaches them to
   the release with a `SHA256SUMS` file, and publishes the Kali image to `ghcr.io/cristhianzl/bearscan`
   for amd64 and arm64 with the version and `latest` tags.
