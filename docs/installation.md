# Installation

bearscan is a Python command-line tool. It needs **Python 3.12 or newer** and runs on Linux (including Kali)
and macOS. Everything beyond the core install is optional: bearscan detects what else is installed at every
run and uses it.

- [Install bearscan](#install-bearscan)
- [Add an LLM reviewer](#add-an-llm-reviewer)
- [Add external tools](#add-external-tools)
- [Add the browser for `--url`](#add-the-browser-for---url)
- [Upgrade and uninstall](#upgrade-and-uninstall)

## Install bearscan

bearscan is published on [PyPI](https://pypi.org/project/bearscan/). Install it as an isolated application
with [pipx](https://pipx.pypa.io/) or [uv](https://docs.astral.sh/uv/):

```bash
pipx install bearscan
# or
uv tool install bearscan
```

Every [GitHub release](https://github.com/cristhianzl/bearscan/releases/latest) also carries the wheel,
the source archive, and a `SHA256SUMS` file, and you can install straight from a tag:

```bash
pipx install git+https://github.com/cristhianzl/bearscan.git@v0.3.1
```

Check the install:

```bash
bearscan --version
```

> [!NOTE]
> On Kali, Debian, and Ubuntu, the system Python is marked as externally managed (PEP 668), so
> `sudo pip install` is refused. Use pipx or uv. See the [Kali Linux guide](kali-linux.md) for a full
> walkthrough.

### From source

```bash
git clone https://github.com/cristhianzl/bearscan.git
cd bearscan
uv sync
uv run bearscan --version
```

## Add an LLM reviewer

The reviewer is optional: `bearscan scan --no-review` runs only the deterministic checks. To triage
findings, set up one of these backends. See [LLM triage](llm-triage.md) for how each one is used.

| Backend | Setup |
|---|---|
| **Claude Code** (default) | Install the CLI from the [setup guide](https://code.claude.com/docs/en/setup) (or `npm install -g @anthropic-ai/claude-code`), then run `claude` once to sign in. |
| **Codex** | `npm install -g @openai/codex`, then `codex login`. |
| **Ollama** | Install from [ollama.com](https://ollama.com/download), then `ollama pull qwen2.5-coder`. |
| **LiteLLM** | Run a [LiteLLM proxy](https://docs.litellm.ai/docs/simple_proxy) or point bearscan at any OpenAI-compatible endpoint. |

## Add external tools

Each tool adds coverage when it is on `PATH`. See [External tools](external-tools.md) for what each one
contributes. There are three ways to get them.

### Let bearscan install them

```bash
bearscan setup              # shows the plan, asks, then installs what is missing
bearscan setup --dry-run    # only show the plan
bearscan setup --yes        # install without asking
```

`bearscan setup` detects your system and installs only the missing tools:

| System | How |
|---|---|
| macOS with Homebrew | one `brew install` with every missing tool Homebrew has (each formula is checked first, so one missing formula never blocks the others), and WhatWeb built from its pinned v0.6.4 release with Homebrew Ruby, because Homebrew does not package it |
| Kali, Debian, or Ubuntu | `sudo apt-get install` for packaged tools, `pipx install semgrep` (or `uv tool install`), and official release binaries in `~/.local/bin`, each verified against its published SHA-256: gitleaks always (Debian and Ubuntu ship a version without `gitleaks git`), osv-scanner always, and trufflehog, trivy, and nuclei when apt lacks them |
| Anything else | prints the manual install command for each tool |

The same plan also adds the browser for `--url` when it is missing; see the next section. On Debian and
Ubuntu without a working `chromium` package it installs `libatomic1` (needed by Playwright's driver) and
runs `playwright install --with-deps chromium`, which also installs the system libraries Chromium needs.

WhatWeb on macOS lives in bearscan's data directory (`~/Library/Application Support/bearscan/whatweb`) with
its own Ruby gems, and `~/.local/bin/whatweb` starts it. The checkout must match the release's commit or
setup stops.

### Use the Kali image instead

With Docker installed, `bearscan scan --docker` runs every tool inside the official Kali image, and nothing
else needs to be installed. See [Docker](docker.md).

### Install them by hand

#### Kali Linux

```bash
sudo apt install -y gitleaks trufflehog trivy testssl.sh sslscan whatweb nuclei
pipx install semgrep
```

Kali does not package osv-scanner. Download the release binary for your architecture:

```bash
mkdir -p ~/.local/bin
arch="$(dpkg --print-architecture)"   # amd64 or arm64
curl -fsSLo ~/.local/bin/osv-scanner \
  "https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_${arch}"
chmod +x ~/.local/bin/osv-scanner
```

#### macOS

```bash
brew install gitleaks trufflehog semgrep trivy osv-scanner testssl sslscan nuclei
```

Homebrew has no WhatWeb formula; let `bearscan setup` build it, or use `--docker`.

#### Other Linux distributions

Use your package manager where the tool is packaged, `pipx install semgrep` for semgrep, and the release
binaries from each project for gitleaks, trufflehog, trivy, osv-scanner, and nuclei. On Debian and Ubuntu,
`bearscan setup` does this for you.

| Tool | Minimum version | Project |
|---|---|---|
| gitleaks | 8.19 (`gitleaks git` subcommand) | <https://github.com/gitleaks/gitleaks> |
| trufflehog | 3.x | <https://github.com/trufflesecurity/trufflehog> |
| semgrep | 1.x | <https://github.com/semgrep/semgrep> |
| trivy | 0.37 (`--scanners misconfig`) | <https://github.com/aquasecurity/trivy> |
| osv-scanner | 2.x (`osv-scanner scan source`) | <https://github.com/google/osv-scanner> |
| testssl.sh | 3.2 | <https://github.com/testssl/testssl.sh> |
| sslscan | 2.x | <https://github.com/rbsec/sslscan> |
| whatweb | 0.5 | <https://github.com/urbanadventurer/WhatWeb> |
| nuclei | 3.x | <https://github.com/projectdiscovery/nuclei> |

nuclei needs its template library. If it is missing, bearscan downloads it on the first `--url` scan and
says so in the notes.

## Add the browser for `--url`

`--url` maps the site with a headless Chromium driven by [Playwright](https://playwright.dev/python/), so it
sees the API calls a single-page app makes. Without it, bearscan falls back to reading HTML links and finds
fewer endpoints. `bearscan setup` installs it for you; by hand:

```bash
uv tool install "bearscan[browser]"               # or: pipx install "bearscan[browser]"
                                                  # (existing pipx install: pipx inject bearscan playwright)
python -m playwright install chromium             # with the Python of bearscan's environment
```

On Kali, `sudo apt install chromium` works instead of Playwright's download: bearscan uses a system
`chromium` or Chrome when Playwright has no browser of its own. To pick a specific executable, set
`BEARSCAN_CHROMIUM=/path/to/chromium`.

## Upgrade and uninstall

```bash
bearscan update             # upgrades with the tool that installed bearscan (uv, pipx, or pip)
bearscan update --check     # only reports whether a newer release exists
pipx uninstall bearscan     # or: uv tool uninstall bearscan
```

Saved runs stay in the data directory listed in [Usage](usage.md#saved-runs) until you delete them.
