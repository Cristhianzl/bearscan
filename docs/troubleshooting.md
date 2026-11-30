# Troubleshooting

## The reviewer

**`Review skipped: Claude Code CLI not found on PATH`**
Install Claude Code and run `claude` once to sign in, or pick another backend with `--llm`. Check with
`claude --version`.

**`Review skipped: Codex CLI not found on PATH`**
Install it with `npm install -g @openai/codex` and run `codex login`.

**`Review batch 1 failed: Codex exited with code 1: ...`**
Usually a missing login or an unavailable model. Run `codex login`, or pass a model your plan includes with
`--model`.

**`Review skipped: ... ollama serve ...` or a 404 that mentions `ollama pull`**
Start the server with `ollama serve` and pull the model you passed (by default
`ollama pull qwen2.5-coder`).

**`--llm litellm needs --model`**
LiteLLM routes by model name, so pass the name configured in your proxy, for example
`--model ollama/llama3.1`.

**`Review skipped: llama.cpp is not reachable ...` (with `--llm llama`)**
Start a local server first with `bearscan model serve` (or your own `llama-server`), then scan in another
terminal. See the [local model guide](local-model.md).

**`llama.cpp ran out of context` or `llama.cpp gives each request 8192 tokens of context` (with `--llm llama`)**
The server's context window is too small for bearscan's prompts, so bearscan stops that stage instead of
failing on every request. Serve the model with `bearscan model serve` or `--serve`, which size the window for
each model, or start llama-server with `--ctx-size 32768` or more and `--parallel 1`: parallel slots split
the window between them.

**`Review    failed: all N review batches failed` (with `--llm llama`)**
Every triage request failed; the notes under the report give each reason. A model that answers without a JSON
object is usually cut off by a small context window (see above).

**`llama.cpp returned HTTP 500: Compute error` (with `--llm llama`)**
The GPU ran out of memory for the model. Serve it with a smaller physical batch (`bearscan model serve
--ubatch 128`), a smaller `--ctx-size`, free memory by closing VMs and emulators, or pick a smaller quant.

**Many findings show *not reviewed***
Only `--max-review` findings (60 by default) are reviewed, in batches of 20. Raise the limit with
`--max-review 200`. Dependency and URL findings are never reviewed.

## External tools

**A tool shows `missing` but is installed**
bearscan looks for it on the `PATH` of the shell that runs bearscan. Check with `command -v <tool>`. After
`pipx install semgrep` or `pipx ensurepath`, open a new terminal.

**`gitleaks failed: ... detected dubious ownership in repository`**
git refuses repositories owned by another user, which is common with folders shared into a VM or a
container. Run `git config --global --add safe.directory <path>` or clone the repository locally.

**`gitleaks failed: ... unknown command "git" for "gitleaks"`**
Your gitleaks is older than 8.19, as in the Debian and Ubuntu packages. Remove it
(`sudo apt remove gitleaks`) and run `bearscan setup`, which installs the current release.

**`gitleaks` and `trufflehog` show `skipped: not the top of a git repository`**
History scanning needs the repository root. Pass the folder that contains `.git`.

**`semgrep failed: ... Failed to download configuration`**
semgrep downloads its rulesets from semgrep.dev at each run. Check your network or proxy settings.

**`osv-scanner found no lockfiles or manifests to check`**
osv-scanner needs a lockfile (`package-lock.json`, `poetry.lock`, `uv.lock`, `go.sum`, and others) to
know your exact versions.

**`testssl.sh` and `sslscan` show `skipped: target is not HTTPS`**
TLS checks need an `https://` URL.

**`testssl.sh failed: testssl.sh could not finish: Can't connect ...`**
The host or port is not reachable from your machine. Check the URL in a browser or with
`curl -I <url>`.

**`trivy failed: ... failed to download` (or a similar network error)**
trivy downloads its check bundle on first use. Check your network or proxy settings, or use `--docker`,
whose image ships the bundle.

**`nuclei failed: ... no templates provided for scan`**
bearscan downloads the templates once when they are missing, so this means the download failed too. Run
`nuclei -update-templates` yourself and check your network.

**A scan takes a long time**
testssl.sh needs one to three minutes per host, nuclei and semgrep can take several minutes, and the first
nuclei run downloads its templates. The live status line shows which tool is running.

## URL checks

**`Playwright is not installed, so pages were read as plain HTML ...`**
The browser crawl is optional. Run `bearscan setup` to add it, or see
[Add the browser for `--url`](installation.md#add-the-browser-for---url).

**`The Playwright driver could not start (...)`**
A system library Playwright needs is missing, usually `libatomic1` on minimal Debian or Ubuntu. Run
`bearscan setup`, or `sudo apt install libatomic1`.

**`Chromium could not start (...)`**
Playwright is installed but has no browser. Run `python -m playwright install chromium` with bearscan's
Python, install your distribution's `chromium` package, or point `BEARSCAN_CHROMIUM` at a Chromium or Chrome
executable.

**`The certificate is not trusted, so the built-in checks read the site without verifying it.`**
Expected for staging with a self-signed certificate: the checks still run. testssl.sh reports the
certificate problem itself.

**Pages behind a login are missing**
The crawl visits what an anonymous visitor can reach. Authenticated crawling is on the
[roadmap](../README.md#roadmap).

## Setup and Docker

**`Docker was not found on PATH`**
Install Docker Desktop on macOS, or the `docker.io` package on Linux, and make sure the Docker daemon is
running. Or install the tools natively with `bearscan setup` and drop `--docker`.

**`The bearscan container exited with code 125`**
Docker could not start the container: usually the daemon is stopped, the image could not be downloaded, or
the path is not shared with Docker Desktop (Settings, Resources, File sharing). The Docker error is printed
right above.

**`--docker --url http://localhost:...` cannot connect**
Inside the container, `localhost` is the container. Use `host.docker.internal`, or run without `--docker`.

**`bearscan setup` says it cannot install a tool**
Your distribution does not package it and bearscan has no other way to install it there. The table shows
the manual install command, or use `--docker`.

**`WhatWeb v0.6.4 in ... is not commit ...`**
The WhatWeb checkout in bearscan's data directory is not the expected code. Delete that folder and run
`bearscan setup` again.

**`uv tool install --force bearscan@latest` installs the old version right after a release**
PyPI lets its package index be cached for up to ten minutes. Add `--refresh-package bearscan`, as
`bearscan update` does, or retry a few minutes later.

**`The upgrade command finished, but bearscan X is still installed`**
Right after a release, PyPI's servers can still hand out the previous package list for a few minutes; try
again later. If it persists, bearscan was installed from a local folder or a git URL, which
`bearscan update` cannot move to a PyPI release: reinstall from PyPI, for example
`uv tool install --force bearscan==<latest>`.

**`bearscan update` says it is up to date right after a release**
PyPI caches its version information for up to 15 minutes. Run it again a little later.

## CI and the ignore file

**The CI step fails with exit code 3**
That is `--fail-on` working: an open finding at or above the threshold remains. Fix it, raise the
threshold, or accept it in `.bearscanignore`.

**`.bearscanignore line N: '...' is not a fingerprint.`**
Each line must be a 16-character finding ID, `rule:<glob>`, `path:<glob>`, or a `#` comment. The line is
skipped; the rest of the file still applies.

## Output

**Where are my runs?**
`~/.local/share/bearscan/runs/` on Linux and `~/Library/Application Support/bearscan/runs/` on macOS. The
last line of each report prints the exact path.

**The report wraps badly in a narrow terminal**
Widen the terminal, or use `--json` and process the output with `jq`.

**`No saved run found for ...` or `No saved run for ...`**
`bearscan report` and `bearscan ignore --dismissed` read the latest saved run of the target. Scan it first,
pass the same `--path` or `--url` you scanned, or pick a run with `bearscan report --run <ID>`.

Still stuck? [Open an issue](https://github.com/cristhianzl/bearscan/issues/new/choose) with the output of
`bearscan --version`, your platform, and the command you ran.
