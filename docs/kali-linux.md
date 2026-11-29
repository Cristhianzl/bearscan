# Kali Linux guide

Kali ships or packages most of the tools bearscan can drive, so a Kali machine gives the most complete
audit. This guide goes from a fresh Kali install to a full scan.

## 1. Install bearscan

Kali marks the system Python as externally managed (PEP 668), so install bearscan with pipx:

```bash
sudo apt update
sudo apt install -y pipx git
pipx ensurepath          # then open a new terminal
pipx install bearscan
bearscan --version
```

bearscan needs Python 3.12 or newer; it has been tested with the Python 3.14 that Kali rolling ships.

## 2. Install the external tools

Let bearscan install everything that is missing (it asks for your sudo password for `apt-get`):

```bash
bearscan setup
```

It runs `apt-get install` for gitleaks, trufflehog, testssl.sh, sslscan, and whatweb, `pipx install semgrep`,
and downloads osv-scanner into `~/.local/bin` after checking its SHA-256. To do the same by hand:

```bash
sudo apt install -y gitleaks trufflehog testssl.sh sslscan whatweb
pipx install semgrep

mkdir -p ~/.local/bin
arch="$(dpkg --print-architecture)"   # amd64 or arm64
curl -fsSLo ~/.local/bin/osv-scanner \
  "https://github.com/google/osv-scanner/releases/latest/download/osv-scanner_linux_${arch}"
chmod +x ~/.local/bin/osv-scanner
```

## 3. Pick a reviewer

Any of these works; skip this step to use `--no-review`.

- **Claude Code:** install it from the [setup guide](https://code.claude.com/docs/en/setup) and run
  `claude` once to sign in.
- **Codex:** `sudo apt install -y nodejs npm && sudo npm install -g @openai/codex`, then `codex login`.
- **Ollama:** install it from [ollama.com](https://ollama.com/download), then
  `ollama pull qwen2.5-coder`. Inside a virtual machine without GPU passthrough, local models run on the
  CPU and are slow; Claude Code or Codex are faster there.

## 4. Check that everything is detected

Run a scan without the reviewer on any git repository:

```bash
bearscan scan --path ~/code/my-repo --no-review
```

The summary panel should list every tool with a result count:

```text
Tools     gitleaks (2)   trufflehog (1)   semgrep (2)   osv-scanner (5)
```

A tool shown as `missing` prints its install command at the end of the report.

## 5. Scan a staging URL

```bash
bearscan scan --url https://staging.example.com
```

testssl.sh takes one to three minutes per host. sslscan runs only if testssl.sh is unavailable, and whatweb
reports version strings exposed by the server. Only scan hosts you own or are authorized to test.

## Running Kali in a virtual machine

If your repositories live on the host and are shared into the VM, git may refuse them because the files are
owned by another user:

```text
gitleaks failed: gitleaks exited with code 1: fatal: detected dubious ownership in repository
```

Mark the shared folder as safe, or clone the repository inside the VM:

```bash
git config --global --add safe.directory /media/sf_code/my-repo
```

Until then, bearscan still scans the current files, but without git it also reads files that `.gitignore`
would exclude.
