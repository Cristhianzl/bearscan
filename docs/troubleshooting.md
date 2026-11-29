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

**A scan takes a long time**
testssl.sh needs one to three minutes per host and semgrep needs longer on large repositories. The live
status line shows which tool is running.

## Output

**Where are my runs?**
`~/.local/share/bearscan/runs/` on Linux and `~/Library/Application Support/bearscan/runs/` on macOS. The
last line of each report prints the exact path.

**The report wraps badly in a narrow terminal**
Widen the terminal, or use `--json` and process the output with `jq`.

Still stuck? [Open an issue](https://github.com/cristhianzl/bearscan/issues/new/choose) with the output of
`bearscan --version`, your platform, and the command you ran.
