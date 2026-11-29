# Installation

bearscan is a Python command-line tool. It needs **Python 3.12 or newer** and runs on Linux (including Kali)
and macOS. Everything beyond the core install is optional: bearscan detects what else is installed at every
run and uses it.

- [Install bearscan](#install-bearscan)
- [Add an LLM reviewer](#add-an-llm-reviewer)
- [Add external tools](#add-external-tools)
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
pipx install git+https://github.com/cristhianzl/bearscan.git@v0.2.1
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
| macOS with Homebrew | one `brew install` for every missing tool |
| Kali, Debian, or Ubuntu | `sudo apt-get install` for packaged tools, `pipx install semgrep` (or `uv tool install`), and the osv-scanner release binary in `~/.local/bin`, verified against its published SHA-256 |
| Anything else | prints the manual install command for each tool |

Tools your distribution does not package are listed with their manual install command.

### Use the Kali image instead

With Docker installed, `bearscan scan --docker` runs every tool inside the official Kali image, and nothing
else needs to be installed. See [Docker](docker.md).

### Install them by hand

#### Kali Linux

```bash
sudo apt install -y gitleaks trufflehog testssl.sh sslscan whatweb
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
brew install gitleaks trufflehog semgrep osv-scanner testssl sslscan whatweb
```

#### Other Linux distributions

Use your package manager where the tool is packaged, `pipx install semgrep` for semgrep, and the release
binaries from each project for gitleaks, trufflehog, and osv-scanner.

| Tool | Minimum version | Project |
|---|---|---|
| gitleaks | 8.19 (`gitleaks git` subcommand) | <https://github.com/gitleaks/gitleaks> |
| trufflehog | 3.x | <https://github.com/trufflesecurity/trufflehog> |
| semgrep | 1.x | <https://github.com/semgrep/semgrep> |
| osv-scanner | 2.x (`osv-scanner scan source`) | <https://github.com/google/osv-scanner> |
| testssl.sh | 3.2 | <https://github.com/testssl/testssl.sh> |
| sslscan | 2.x | <https://github.com/rbsec/sslscan> |
| whatweb | 0.5 | <https://github.com/urbanadventurer/WhatWeb> |

## Upgrade and uninstall

```bash
pipx upgrade bearscan       # or: uv tool upgrade bearscan
pipx uninstall bearscan     # or: uv tool uninstall bearscan
```

Saved runs stay in the data directory listed in [Usage](usage.md#saved-runs) until you delete them.
